#!/usr/bin/env python3
"""IDENTIVYR v1.0 demonstration: an unapproved Kubernetes permission is found, proposed for removal, approved by a
second person, deleted by the executor and verified at the cluster.

  demo.py start            prepare the scenario and start the core and the Approval Authority
  demo.py run CASE         one of the three cases below; it waits for the two people where they decide
  demo.py stop             stop both processes, delete the demonstration's objects and its private files

  successful               the binding goes, and the access with it
  access-remains           the binding goes, but another binding still gives the same access
  undeterminable           the binding goes, but nobody can ask about everything that its role gave

It needs the admin plane and the Kind lab already running and the five jars built: see the demonstration guide (demo.md).

The script never decides for a person: the proposal, its confirmation and its approval are given in the browser, by two
people with a second factor each. If the console is running, the proposal is made there. If it is not, the script stands in
for its page and says so: it opens the console's sign-in and sends the request with the token of the person who signed in.

It writes on the lab cluster only, in the lab's first covered namespace, objects named idv-demo-*. Its private files
are in infra/admin-plane/.secrets/demo, the others in .lab-data/<project>/demo. Secret values are never printed.
Environment: IDV_LAB_PROJECT and the lab's port variables, as admin-plane.sh; IDV_KUBECTL or kubectl on PATH.
"""

import argparse
import base64
import hashlib
import http.client
import http.server
import json
import os
import secrets
import shutil
import signal
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from pathlib import Path

REPOSITORY = Path(__file__).resolve().parents[2]
ADMIN_PLANE = REPOSITORY / "infra/admin-plane"
ADMIN_SECRETS = ADMIN_PLANE / ".secrets"
KUBERNETES_LAB = REPOSITORY / "infra/kubernetes-lab"
PROJECT = os.environ.get("IDV_LAB_PROJECT", "identivyr-admin")
LAB_DATA = REPOSITORY / ".lab-data" / PROJECT
WORK = LAB_DATA / "demo"
PRIVATE = ADMIN_SECRETS / "demo"

PORTS = {name: os.environ.get(f"IDV_LAB_{name}_PORT", default) for name, default in (
    ("KEYCLOAK", "8180"), ("PLATFORM_DB", "15432"), ("APPROVAL_DB", "15433"), ("EXECUTOR_DB", "15434"), ("INGEST", "18443"))}
CORE_PORT, AUTHORITY_PORT, CHANNEL_PORT = 8080, 8083, 8444      # the console and the realm of the lab expect the first two
CONSOLE, CONSOLE_PORT = "identivyr-admin-web", 4200                # the realm accepts the console's sign-in there only
REALM = f"https://localhost:{PORTS['KEYCLOAK']}/realms/identivyr-admin/protocol/openid-connect"
APPROVAL = f"http://approval.localhost:{AUTHORITY_PORT}/approval"
CORE, AUTHORITY = "spiffe://identivyr.lab/core", "spiffe://identivyr.lab/approval-authority"
VERIFIER = "spiffe://identivyr.lab/access-verifier"
EXECUTOR, READ_PLANE = "spiffe://identivyr.lab/executor/kubernetes", "spiffe://identivyr.lab/read-plane/default"
CLUSTER = "k8s-lab"             # the name of the cluster as a source system
REQUESTER, APPROVER = "idv-admin", "idv-approver"
KEY_ID = "approval-1"
ROLE, ANY_ROLE, UNAPPROVED, APPROVED = "idv-demo-secret-reader", "idv-demo-secret-any", "idv-demo-unapproved", "idv-demo-approved"
ACCOUNT = {"successful": "idv-demo-reports", "access-remains": "idv-demo-batch", "undeterminable": "idv-demo-reports"}
CONCLUSION = {"successful": "VERIFIED", "access-remains": "NOT_SATISFIED", "undeterminable": "PARTIALLY_VERIFIED"}
QUESTION = ("get", "secrets")   # what the first role gives; the second gives it too, with a wildcard
CLOCK_MARGIN = 10               # seconds: the core ignores evidence that began earlier than this after the outcome
WAIT_FOR_PEOPLE = 30 * 60


class DemoError(Exception):
    pass


def say(text: str = "") -> None:
    print(text, flush=True)


def step(number: int, text: str) -> None:
    say(f"\n{number}. {text}")


def result(text: str) -> None:
    say(f"   {text}")


def stand_in(text: str) -> None:
    say(f"   STAND-IN: {text}")


# --- Commands ---------------------------------------------------------------------------------------------------------

def command(*arguments, label: str, data: str | None = None, allowed: tuple = (0,)) -> str:
    """Runs a command. Its output is shown only when it fails."""
    done = subprocess.run([str(a) for a in arguments], input=data, capture_output=True, text=True)
    if done.returncode not in allowed:
        raise DemoError(f"{label} failed, exit status {done.returncode}:\n{(done.stderr + done.stdout).strip()[-1500:]}")
    return done.stdout


def product(app: str, *arguments: str, log: str, env: dict) -> int:
    """Runs one of the product's commands to its end, with its whole output in a log. Returns its exit status."""
    with open(WORK / f"{log}.log", "w", encoding="utf-8") as out:
        return subprocess.run([java(), "-jar", str(jar(app)), *arguments], env={**os.environ, **env}, stdout=out, stderr=subprocess.STDOUT).returncode


def lab(*arguments: str) -> None:
    command(KUBERNETES_LAB / "kubernetes-lab.sh", *arguments, label=f"kubernetes-lab.sh {arguments[0]}")


def kubectl(*arguments, data: str | None = None, allowed: tuple = (0,)) -> str:
    """As the lab's administrator, always with the lab's own kubeconfig and context."""
    binary = os.environ.get("IDV_KUBECTL") or shutil.which("kubectl")
    if not binary:
        raise DemoError("kubectl was not found: set IDV_KUBECTL")
    return command(binary, "--kubeconfig", KUBERNETES_LAB / ".secrets/admin/kubeconfig", "--context", "kind-identivyr",
                   *arguments, label=f"kubectl {arguments[0]}", data=data, allowed=allowed)


def sql(service: str, database: str, statement: str) -> str:
    return command("docker", "compose", "--project-name", PROJECT, "--project-directory", ADMIN_PLANE, "-f", ADMIN_PLANE / "compose.yaml",
                   "exec", "-T", "-u", "postgres", service, "psql", "--no-psqlrc", "-v", "ON_ERROR_STOP=1", "-qtA", "-d", database,
                   "-c", statement, label=f"the query on {service}").strip()


def jar(name: str) -> Path:
    found = sorted((REPOSITORY / f"backend/apps/{name}/target").glob(f"{name}-*-exec.jar"))
    if len(found) != 1:
        raise DemoError(f"{len(found)} runnable jars of {name}: build them first (see the guide)")
    return found[0]


def java() -> str:
    home = os.environ.get("JAVA_HOME")
    return str(Path(home) / "bin/java") if home else "java"


def write(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def private(name: str, text: str) -> Path:
    path = PRIVATE / name
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    path.unlink(missing_ok=True)
    with open(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w", encoding="utf-8") as out:
        out.write(text)
    return path


# --- The two processes --------------------------------------------------------------------------------------------------

def ready(port: int) -> bool:
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/actuator/health/readiness", timeout=2) as answer:
            return answer.status == 200
    except (OSError, http.client.HTTPException):
        return False


def listening(port: int) -> bool:
    try:
        urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=2).close()
    except urllib.error.HTTPError:
        return True
    except (OSError, http.client.HTTPException):
        return False
    return True


def console_answers() -> bool:
    """Whether what answers on the console's address is the console. Its development server listens on one of the two
    loopback addresses, so the name is asked, as a browser does."""
    try:
        with urllib.request.urlopen(f"http://localhost:{CONSOLE_PORT}/", timeout=5) as answer:
            return b"<idv-root>" in answer.read(100_000)
    except (OSError, http.client.HTTPException):
        return False


def launch(name: str, app: str, port: int, env: dict, *arguments: str) -> None:
    if listening(port):
        raise DemoError(f"port {port} is in use: stop what is listening there, or run 'demo.py stop'")
    log = WORK / f"{name}.log"
    with open(log, "w", encoding="utf-8") as out:
        process = subprocess.Popen([java(), "-jar", str(jar(app)), *arguments], env={**os.environ, **env}, stdout=out,
                                   stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, start_new_session=True)
    write(WORK / f"{name}.pid", str(process.pid))
    for _ in range(90):
        if ready(port):
            result(f"{name} ready on port {port}")
            return
        if process.poll() is not None:
            break
        time.sleep(1)
    raise DemoError(f"{name} did not become ready: see {log}")


def end(name: str, app: str) -> None:
    """Ends the process that this script started, and only if the identifier still belongs to it."""
    file = WORK / f"{name}.pid"
    if not file.exists():
        return
    pid = int(file.read_text())
    ours = lambda: f"{app}-" in subprocess.run(["ps", "-o", "args=", "-p", str(pid)], capture_output=True, text=True).stdout  # noqa: E731
    if ours():
        os.kill(pid, signal.SIGTERM)
        for _ in range(60):
            if not ours():
                break
            time.sleep(0.5)
        else:
            raise DemoError(f"{name} (process {pid}) did not stop")
    file.unlink()
    result(f"{name} stopped")


# --- Preparation --------------------------------------------------------------------------------------------------------

def service_certificate(name: str, identity: str, usage: str) -> None:
    """A key pair with a certificate of the lab's service CA: <name>.key and .pem, and both in <name>.p12."""
    pki, key, request, certificate = ADMIN_SECRETS / "service-pki", PRIVATE / f"{name}.key", PRIVATE / f"{name}.csr", PRIVATE / f"{name}.pem"
    private(f"{name}.key", command("openssl", "genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", label="openssl"))
    command("openssl", "req", "-new", "-key", key, "-subj", f"/O=IDENTIVYR lab/CN={name}", "-out", request, label="openssl")
    names = f"uri:{identity}" + (",dns:localhost,ip:127.0.0.1" if usage == "serverAuth" else "")
    keytool = str(Path(java()).with_name("keytool")) if os.environ.get("JAVA_HOME") else "keytool"
    command(keytool, "-gencert", "-rfc", "-alias", "ca", "-keystore", pki / "ca.p12", "-storepass:file", pki / "ca_password", "-infile", request,
            "-outfile", certificate, "-startdate", "-1d", "-validity", "8", "-ext", "bc:c=ca:false", "-ext", "ku:c=digitalSignature",
            "-ext", f"eku={usage}", "-ext", f"san={names}", label="keytool")
    request.unlink()
    command("openssl", "pkcs12", "-export", "-name", "service", "-inkey", key, "-in", certificate, "-certfile", pki / "ca.pem",
            "-out", PRIVATE / f"{name}.p12", "-passout", f"file:{PRIVATE / 'store_password'}", label="openssl")
    (PRIVATE / f"{name}.p12").chmod(0o600)


def make_identities() -> None:
    if not (ADMIN_SECRETS / "service-pki/ca.p12").exists():
        raise DemoError("no service certificates: run 'infra/admin-plane/admin-plane.sh service-pki' first")
    shutil.rmtree(PRIVATE, ignore_errors=True)
    password = secrets.token_hex(24)
    private("store_password", password)
    service_certificate("authority", AUTHORITY, "serverAuth")
    service_certificate("executor", EXECUTOR, "clientAuth")
    service_certificate("core-client", CORE, "clientAuth")
    service_certificate("verifier", VERIFIER, "clientAuth")
    keytool = str(Path(java()).with_name("keytool")) if os.environ.get("JAVA_HOME") else "keytool"
    command(keytool, "-importcert", "-noprompt", "-alias", "service-ca", "-file", ADMIN_SECRETS / "service-pki/ca.pem", "-keystore",
            PRIVATE / "truststore.p12", "-storetype", "PKCS12", "-storepass:file", PRIVATE / "store_password", label="keytool")
    # Each process reads a directory with its own secrets only.
    for process, lab_secrets in (("core", "core-runtime"), ("authority", "approval-runtime"), ("executor", "executor-runtime")):
        for file in (ADMIN_SECRETS / lab_secrets).iterdir():
            private(f"{process}-runtime/{file.name}", file.read_text())
    for name in ("approval_channel_keystore_password", "approval_channel_truststore_password"):
        private(f"authority-runtime/{name}", password)
    for name in ("service_keystore_password", "service_truststore_password"):
        private(f"executor-runtime/{name}", password)
        private(f"verifier-runtime/{name}", password)
    for name in ("identivyr_authority_client_keystore_password", "identivyr_authority_client_truststore_password"):
        private(f"core-runtime/{name}", password)
    # The executor knows the public half of the key that signs the grants.
    write(WORK / "grant-key.pem", command("openssl", "pkey", "-in", ADMIN_SECRETS / "approval-signing/approval_signing_key.pem", "-pubout",
                                          label="openssl"))


def settings() -> dict[str, str]:
    """What the Kind lab wrote about its cluster: no secrets."""
    lines = (LAB_DATA / "kubernetes/connector.properties").read_text(encoding="utf-8").splitlines()
    return dict(line.split("=", 1) for line in lines if line)


def rbac(kind: str, name: str, **content) -> dict:
    version = "v1" if kind == "ServiceAccount" else "rbac.authorization.k8s.io/v1"
    return {"apiVersion": version, "kind": kind, "metadata": {"name": name, "labels": {"identivyr-demo": "true"}}, **content}


def binding(name: str, account: str, namespace: str, role: str = ROLE) -> dict:
    return rbac("RoleBinding", name, roleRef={"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": role},
                subjects=[{"kind": "ServiceAccount", "name": account, "namespace": namespace}])


def apply(namespace: str, *objects: dict) -> None:
    kubectl("apply", "-n", namespace, "-f", "-", data=json.dumps({"apiVersion": "v1", "kind": "List", "items": list(objects)}))


def write_declarations(namespaces: list[str]) -> None:
    """The approved state: the RoleBindings that the cluster holds now, before the demonstration changes it. An
    organization would write this file and keep it under review; here it is taken from the prepared lab."""
    people = json.loads((LAB_DATA / "synthetic-org/organization.json").read_bytes())["hr_records"]
    owner = sorted(p["employee_number"] for p in people if p["employment_status"] == "active")[0]
    bindings, owners = [], []
    for namespace in namespaces:
        for b in json.loads(kubectl("get", "rolebindings", "-n", namespace, "-o", "json"))["items"]:
            bindings.append({"source": CLUSTER, "namespace": namespace, "name": b["metadata"]["name"],
                             "roleRef": {"kind": b["roleRef"]["kind"], "name": b["roleRef"]["name"]},
                             "subjects": [{"kind": s["kind"], "namespace": s.get("namespace", ""), "name": s["name"]} for s in b.get("subjects", [])]})
        for a in json.loads(kubectl("get", "serviceaccounts", "-n", namespace, "-o", "json"))["items"]:
            owners.append({"source": CLUSTER, "type": "k8s.service-account", "namespace": namespace, "name": a["metadata"]["name"], "owner": owner})
    write(WORK / "declarations.json", json.dumps({
        "schema": "identivyr.governance-declarations/v1", "id": "idv-demo", "version": 1, "people": "hr", "directories": [],
        "clusters": [CLUSTER], "nonHumanOwners": owners, "roleBindings": bindings, "privilegedGroups": [], "exceptions": []}, indent=1))
    result(f"approved state declared: {len(bindings)} RoleBindings in {len(namespaces)} namespaces")


def account(name: str) -> str:
    """The identifier that Keycloak gave to an account of the lab, as the authority sees it."""
    found = sql("postgres", "keycloak", "select u.id from user_entity u join realm r on r.id = u.realm_id "
                                        f"where r.name = 'identivyr-admin' and u.username = '{name}'")
    return str(uuid.UUID(found))


def write_configuration(cluster: dict[str, str]) -> None:
    namespaces = cluster["namespaces"].split(",")
    cluster_kinds = ["k8s.cluster-role", "k8s.cluster-role-binding", "k8s.policy-rule", "k8s.binding-subject"]
    cluster_links = ["k8s.has-rule", "k8s.has-subject", "k8s.binds-role", "k8s.subject-service-account"]
    kinds = ["k8s.namespace", "k8s.service-account", "k8s.role", "k8s.role-binding", "k8s.policy-rule", "k8s.binding-subject"]
    # JSON is also YAML.
    write(WORK / "core.yml", json.dumps({"identivyr": {
        "observation-ingest": {"clients": [{"identity": READ_PLANE, "connector-instances": [
            {"id": "hr-csv-1", "source": "hr", "connector-type": "hr-csv", "modes": ["FULL"], "consistency": ["BRACKETED"],
             "capabilities": ["FULL_DISCOVERY", "CHANGE_BRACKETING"],
             "grants": [{"partitions": ["source"], "object-types": ["hr.org-unit", "hr.employee"],
                         "relationship-types": ["hr.member-of", "hr.reports-to", "hr.part-of", "hr.headed-by"]}]},
            {"id": "k8s-lab-1", "source": CLUSTER, "connector-type": "kubernetes", "modes": ["FULL"], "consistency": ["POINT_IN_TIME"],
             "capabilities": ["FULL_DISCOVERY", "PAGINATION", "POINT_IN_TIME_READ"], "source-identity": cluster["cluster-uid"],
             "grants": [{"partitions": ["cluster"], "object-types": cluster_kinds, "relationship-types": cluster_links},
                        {"partitions": [f"namespace:{n}" for n in namespaces], "object-types": kinds,
                         "relationship-types": ["k8s.in-namespace", *cluster_links]}]}]}]},
        "identity": {"authoritative-source": "hr", "laboratory": True},
        "remediation": {"enabled": True, "verifier": VERIFIER, "poll-interval": "1s", "clock-margin": f"{CLOCK_MARGIN}s",
                        "authority": {"endpoint": f"https://127.0.0.1:{CHANNEL_PORT}", "identity": AUTHORITY,
                                      "keystore": str(PRIVATE / "core-client.p12"), "truststore": str(PRIVATE / "truststore.p12")},
                        "sources": [{"source": CLUSTER, "executor": EXECUTOR, "access-review": True}]}}}, indent=1))
    common = {"core.endpoint": f"https://127.0.0.1:{PORTS['INGEST']}", "core.identity": CORE, "delivery.batch-size": "200",
              "tls.keystore": ADMIN_SECRETS / "service-pki/read-plane.p12", "tls.truststore": ADMIN_SECRETS / "service-pki/read-plane-truststore.p12"}
    for name, values in {
            "read-plane-hr": {"connector.instance": "hr-csv-1", "connector.type": "hr-csv", "connector.source": "hr",
                              "connector.setting.directory": LAB_DATA / "hr", **common},
            "read-plane-cluster": {"connector.instance": "k8s-lab-1", "connector.type": "kubernetes", "connector.source": CLUSTER,
                                   **{f"connector.setting.{k}": v for k, v in cluster.items()}, "connector.setting.page-size": "50", **common},
            "executor": {"executor.identity": EXECUTOR, "executor.halt-file": WORK / "halt",
                         "ledger.url": f"jdbc:postgresql://127.0.0.1:{PORTS['EXECUTOR_DB']}/identivyr_executor",
                         "authority.endpoint": f"https://127.0.0.1:{CHANNEL_PORT}", "authority.identity": AUTHORITY,
                         f"authority.key.{KEY_ID}": WORK / "grant-key.pem", "tls.keystore": PRIVATE / "executor.p12",
                         "tls.truststore": PRIVATE / "truststore.p12", "kubernetes.api-server": cluster["api-server"],
                         "kubernetes.ca-file": cluster["ca-file"], "kubernetes.namespaces": cluster["namespaces"]},
            "verifier": {"core.endpoint": common["core.endpoint"], "core.identity": CORE, "tls.keystore": PRIVATE / "verifier.p12",
                         "tls.truststore": PRIVATE / "truststore.p12", f"cluster.{CLUSTER}.uid": cluster["cluster-uid"],
                         f"cluster.{CLUSTER}.api-server": cluster["api-server"], f"cluster.{CLUSTER}.ca-file": cluster["ca-file"]}}.items():
        write(WORK / f"{name}.properties", "".join(f"{k}={v}\n" for k, v in values.items()))
    write(WORK / "authority.yml", json.dumps({"identivyr": {"authority": {
        "targets": [{"source": CLUSTER, "cluster-uid": cluster["cluster-uid"], "executor": EXECUTOR}],
        "protected-namespaces": ["identivyr-system"],
        # Two people, one account each: the authority lets nobody else approve. That they are two is our word (R-02).
        "people": [[account(REQUESTER)], [account(APPROVER)]]}}}, indent=1))


def start() -> None:
    for app in ("core-app", "read-plane-app", "approval-authority-app", "executor-app", "access-verifier-app"):
        jar(app)
    for name, port in (("the core", CORE_PORT), ("the authority", AUTHORITY_PORT)):
        if listening(port):
            raise DemoError(f"port {port} of {name} is in use: stop what is listening there, or run 'demo.py stop'")
    WORK.mkdir(parents=True, exist_ok=True)

    step(1, "The lab: people, cluster, identities")
    make_identities()
    result("certificates for the authority, the executor, the verifier and the core issued by the lab's service CA")
    command(ADMIN_PLANE / "admin-plane.sh", "hr-export", label="hr-export")
    for action in ("fixtures", "identity", "executor-identity", "verifier-identity", "token"):
        lab(action)
    cluster = settings()
    namespace = cluster["namespaces"].split(",")[0]
    result(f"cluster {cluster['cluster-uid']}, demonstration namespace {namespace}")

    step(2, "The approved state")
    remove_objects(namespace)
    apply(namespace, *(rbac("Role", role, rules=[{"apiGroups": [""], "resources": [QUESTION[1]], "verbs": [verb]}])
                       for role, verb in ((ROLE, QUESTION[0]), (ANY_ROLE, "*"))),
          *(rbac("ServiceAccount", a) for a in sorted(set(ACCOUNT.values()))), binding(APPROVED, ACCOUNT["access-remains"], namespace))
    write_declarations(cluster["namespaces"].split(","))
    write_configuration(cluster)

    step(3, "The core and the Approval Authority")
    pki = ADMIN_SECRETS / "service-pki"
    launch("core", "core-app", CORE_PORT, {
        "IDENTIVYR_CORE_SECRETS_DIR": str(PRIVATE / "core-runtime"), "IDENTIVYR_CORE_PORT": str(CORE_PORT),
        "IDENTIVYR_VIEWED_OBJECT_KEYS_FILE": str(ADMIN_SECRETS / "core-viewed-objects/viewed_object_keys"),
        "IDENTIVYR_PLATFORM_DB_PORT": PORTS["PLATFORM_DB"], "IDENTIVYR_INGEST_ENABLED": "true", "IDENTIVYR_INGEST_PORT": PORTS["INGEST"],
        "IDENTIVYR_INGEST_KEYSTORE": str(pki / "core.p12"), "IDENTIVYR_INGEST_TRUSTSTORE": str(pki / "core-truststore.p12"),
    }, f"--spring.config.additional-location=file:{WORK / 'core.yml'}")
    launch("authority", "approval-authority-app", AUTHORITY_PORT, {
        "IDENTIVYR_APPROVAL_SECRETS_DIR": str(PRIVATE / "authority-runtime"), "IDENTIVYR_APPROVAL_DB_PORT": PORTS["APPROVAL_DB"],
        "IDENTIVYR_APPROVAL_SIGNING_KEY_FILE": str(ADMIN_SECRETS / "approval-signing/approval_signing_key.pem"),
        "IDENTIVYR_APPROVAL_SIGNING_KEY_ID": KEY_ID, "IDENTIVYR_APPROVAL_AUTHORITY_PORT": str(AUTHORITY_PORT),
        "IDENTIVYR_APPROVAL_PUBLIC_ORIGIN": APPROVAL.removesuffix("/approval"),
        "IDENTIVYR_ADMIN_OIDC_ISSUER_URI": f"https://localhost:{PORTS['KEYCLOAK']}/realms/identivyr-admin",
        "IDENTIVYR_APPROVAL_CHANNEL_ENABLED": "true", "IDENTIVYR_APPROVAL_CHANNEL_PORT": str(CHANNEL_PORT),
        "IDENTIVYR_APPROVAL_CHANNEL_KEYSTORE": str(PRIVATE / "authority.p12"), "IDENTIVYR_APPROVAL_CHANNEL_TRUSTSTORE": str(PRIVATE / "truststore.p12"),
    }, f"--spring.config.additional-location=file:{WORK / 'authority.yml'}")

    step(4, "First reading of both sources")
    if discover("hr") or discover("cluster"):
        raise DemoError(f"a discovery failed: see {WORK}/read-plane-*.log")
    result("HR and Kubernetes read")
    evaluate()
    found = findings("rule = 'G03' and open")
    if found:
        raise DemoError(f"{len(found)} open findings on RoleBindings before the demonstration changes anything")
    result("no RoleBinding differs from the approved state")
    say(f"\nReady. The two people sign in at {APPROVAL}\n"
        f"  {REQUESTER:13} requests; temporary password in {ADMIN_SECRETS / 'initial_admin_password'}\n"
        f"  {APPROVER:13} approves; temporary password in {ADMIN_SECRETS / 'initial_approver_password'}\n"
        "At the first sign-in each chooses a password and enrols a second factor. Use two browser profiles, or a private window.\n"
        "Then: infra/demo/demo.py run successful")


def remove_objects(namespace: str) -> None:
    kubectl("delete", "rolebindings,roles,serviceaccounts", "-n", namespace, "-l", "identivyr-demo=true", "--ignore-not-found")


def stop() -> None:
    end("authority", "approval-authority-app")
    end("core", "core-app")
    if (LAB_DATA / "kubernetes/connector.properties").exists() and (KUBERNETES_LAB / ".secrets/admin/kubeconfig").exists():
        remove_objects(settings()["namespaces"].split(",")[0])
        result("objects idv-demo-* deleted from the cluster")
    shutil.rmtree(PRIVATE, ignore_errors=True)
    (ADMIN_SECRETS / "read-plane/kubernetes_token").unlink(missing_ok=True)
    result(f"private files of the demonstration deleted; the logs stay in {WORK}")


# --- The product's own steps ---------------------------------------------------------------------------------------------

def discover(source: str) -> int:
    """One discovery by the read plane, delivered to the core."""
    return product("read-plane-app", "discover", log=f"read-plane-{source}", env={
        "IDENTIVYR_READ_PLANE_CONFIG": str(WORK / f"read-plane-{source}.properties"), "IDENTIVYR_READ_PLANE_SECRETS_DIR": str(ADMIN_SECRETS / "read-plane")})


def discover_cluster() -> None:
    lab("token")
    if discover("cluster"):
        raise DemoError(f"the discovery of the cluster failed: see {WORK}/read-plane-cluster.log")


def evaluate() -> None:
    status = product("core-app", "governance-evaluate", f"--spring.config.additional-location=file:{WORK / 'core.yml'}", log="governance-evaluate", env={
        "IDENTIVYR_CORE_SECRETS_DIR": str(PRIVATE / "core-runtime"), "IDENTIVYR_PLATFORM_DB_PORT": PORTS["PLATFORM_DB"],
        "IDENTIVYR_GOVERNANCE_DECLARATIONS": str(WORK / "declarations.json")})
    if status:
        raise DemoError(f"the evaluation ended with status {status}: see {WORK}/governance-evaluate.log")


def findings(condition: str) -> list[dict]:
    return json.loads(sql("platform-db", "identivyr", "select coalesce(json_agg(json_build_object('key', finding_key, 'change', change, 'object', object_id, "
                          f"'document', document::json) order by finding_key), '[]'::json) from identivyr.governance_finding where {condition}"))


def finding_of(uid: str) -> dict:
    found = findings(f"rule = 'G03' and object_id = '{uuid.UUID(uid)}'")
    if len(found) != 1:
        raise DemoError(f"{len(found)} findings about the RoleBinding, expected 1")
    return found[0]


def person_token(purpose: str) -> str:
    """The console's own sign-in (authorization code with PKCE, second factor), taken over on the console's address. The
    person signs in at Keycloak; this script sees neither the password nor the code of the second factor."""
    verifier, state = secrets.token_urlsafe(48), secrets.token_urlsafe(24)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    page, codes, refusals = f"http://localhost:{CONSOLE_PORT}/", [], []
    sign_in = f"{REALM}/auth?" + urllib.parse.urlencode({
        "response_type": "code", "client_id": CONSOLE, "redirect_uri": page, "scope": "openid", "acr_values": "mfa", "max_age": "300",
        "state": state, "nonce": secrets.token_urlsafe(24), "code_challenge": challenge, "code_challenge_method": "S256"})

    class Page(http.server.BaseHTTPRequestHandler):
        timeout = 10                                    # a browser may open a connection and send nothing on it

        def do_GET(self) -> None:  # noqa: N802
            address = urllib.parse.urlsplit(self.path)
            query = {k: v[0] for k, v in urllib.parse.parse_qs(address.query).items()}
            mine = address.path == "/" and query.get("state") == state and "code" in query
            ended = address.path == "/" and query.get("state") == state and "error" in query
            if mine:
                codes.append(query["code"])
            if ended:
                refusals.append(query["error"])
            self.send_response(200 if mine or ended else 302 if address.path == "/" and not query else 404)
            if address.path == "/" and not query:
                self.send_header("Location", sign_in)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(b"Signed in. Go back to the terminal." if mine else b"The sign-in was not completed." if ended else b"")

        def log_message(self, *_) -> None:
            """The address holds the code: it goes into no log."""

    try:
        server = http.server.ThreadingHTTPServer(("127.0.0.1", CONSOLE_PORT), Page)
    except OSError as problem:
        raise DemoError(f"port {CONSOLE_PORT} is in use, and the console does not answer there: stop that program, or start the console") from problem
    with server:
        say(f"   -> {REQUESTER} {purpose}: {page}")
        server.timeout, end_of_wait = 1, time.monotonic() + WAIT_FOR_PEOPLE
        while not codes:
            if refusals:
                raise DemoError(f"the sign-in ended with {refusals[0][:60]!r}: nothing was proposed")
            if time.monotonic() > end_of_wait:
                raise DemoError(f"nobody signed in within {WAIT_FOR_PEOPLE // 60} minutes: nothing was proposed")
            server.handle_request()
    status, answer = call(f"{REALM}/token", urllib.parse.urlencode({
        "grant_type": "authorization_code", "client_id": CONSOLE, "code": codes[0], "redirect_uri": page, "code_verifier": verifier}).encode(), {})
    if status != 200:
        raise DemoError(f"Keycloak gave no token for the console: {status} {answer.get('error', '')}")
    return answer["access_token"]


def call(address: str, data: bytes, headers: dict) -> tuple[int, dict]:
    trusted = ssl.create_default_context(cafile=str(ADMIN_SECRETS / "identity-tls/ca.pem")) if address.startswith("https:") else None
    try:
        with urllib.request.urlopen(urllib.request.Request(address, data=data, headers=headers), timeout=20, context=trusted) as answer:
            return answer.status, json.load(answer)
    except urllib.error.HTTPError as refused:
        raw = refused.read()
        try:
            return refused.code, json.loads(raw)
        except ValueError:
            return refused.code, {}


def proposed_in_the_console(finding: dict) -> str:
    """Waits until the core has recorded the proposal that a person makes on the console's page of the finding."""
    say(f"   -> {REQUESTER} opens the finding and proposes the deletion: http://localhost:{CONSOLE_PORT}/findings/detail?"
        + urllib.parse.urlencode({"id": finding["key"]}))
    end_of_wait = time.monotonic() + WAIT_FOR_PEOPLE
    while True:
        # The finding is about the UID of a RoleBinding that this run has just made: it has no earlier proposal.
        operation = sql("platform-db", "identivyr", f"select operation_id from identivyr.remediation where finding_key = '{finding['key']}'").strip()
        if operation:
            return str(uuid.UUID(operation))
        if time.monotonic() > end_of_wait:
            raise DemoError(f"nobody proposed the deletion within {WAIT_FOR_PEOPLE // 60} minutes")
        time.sleep(2)


def propose(finding: dict) -> str:
    """The person's request to the core: it names the finding and nothing else. The core writes the document."""
    if console_answers():
        return proposed_in_the_console(finding)
    stand_in("the console is not running. The script opens its sign-in and sends the request for the person.")
    token = person_token("signs in and proposes the deletion")
    status, answer = call(f"http://127.0.0.1:{CORE_PORT}/api/v1/admin/remediations", json.dumps({"finding": finding["key"]}).encode(),
                          {"Authorization": f"Bearer {token}", "Content-Type": "application/json"})
    if status != 201:
        hint = f": sign in as {REQUESTER}, and complete the sign-in within 5 minutes" if status in (401, 403) else ""
        raise DemoError(f"the core refused the proposal: {status} {answer.get('error', '')}".rstrip() + hint)
    return answer["summary"]["operation"]


def remediation(operation: str) -> dict:
    """The last state that the core recorded."""
    return json.loads(sql("platform-db", "identivyr", "select json_build_object('state', state, 'conclusion', conclusion, 'authority', authority_state, "
                          "'outcome', attempt_outcome, 'detail', detail, 'evidence', evidence::json) from identivyr.remediation_event "
                          f"where operation_id = '{uuid.UUID(operation)}' order by number desc limit 1"))


def follow(operation: str, reached, waiting: str, seconds: int) -> dict:
    """Waits until the core knows what is expected. A remediation that the core has closed changes no more."""
    end_of_wait = time.monotonic() + seconds
    while True:
        now = remediation(operation)
        if reached(now):
            return now
        if now["state"] == "CLOSED":
            raise DemoError(f"the remediation is closed as {now['conclusion']} ({now['authority'] or now['detail']}), and the demonstration ends here")
        if time.monotonic() > end_of_wait:
            raise DemoError(f"{waiting} within {seconds // 60} minutes; the remediation is {now['state']}, at the authority {now['authority']}")
        time.sleep(2)


def decision(operation: str, reached: tuple[str, ...], who: str) -> None:
    say(f"   -> {who}: {APPROVAL}/operations/{operation}")
    follow(operation, lambda now: now["authority"] in reached, "nobody decided", WAIT_FOR_PEOPLE)


def execute() -> None:
    lab("executor-token")
    private("executor-runtime/kubernetes_token", (KUBERNETES_LAB / ".secrets/executor/kubernetes_token").read_text())
    status = product("executor-app", "execute", log="executor", env={
        "IDENTIVYR_EXECUTOR_CONFIG": str(WORK / "executor.properties"), "IDENTIVYR_EXECUTOR_SECRETS_DIR": str(PRIVATE / "executor-runtime")})
    if status:
        raise DemoError(f"the executor ended with status {status}: see {WORK}/executor.log and the troubleshooting guide")


def verify() -> None:
    lab("verifier-token")
    private(f"verifier-runtime/kubernetes_token_{CLUSTER}", (KUBERNETES_LAB / ".secrets/verifier/kubernetes_token").read_text())
    status = product("access-verifier-app", log="verifier", env={
        "IDENTIVYR_VERIFIER_CONFIG": str(WORK / "verifier.properties"), "IDENTIVYR_VERIFIER_SECRETS_DIR": str(PRIVATE / "verifier-runtime")})
    if status:
        raise DemoError(f"the access verifier ended with status {status}: see {WORK}/verifier.log")


# --- What the cluster says -----------------------------------------------------------------------------------------------

def uid_of(namespace: str, name: str) -> str:
    """The UID of the RoleBinding, or an empty string if the cluster says that there is none."""
    return kubectl("get", "rolebinding", name, "-n", namespace, "--ignore-not-found", "-o", "jsonpath={.metadata.uid}").strip()


def allowed(namespace: str, account: str) -> bool:
    """The cluster's own answer for the ServiceAccount."""
    answer = kubectl("auth", "can-i", *QUESTION, "-n", namespace, f"--as=system:serviceaccount:{namespace}:{account}", allowed=(0, 1)).strip()
    if answer not in ("yes", "no"):
        raise DemoError("the cluster gave no answer about the access: it is not known")
    return answer == "yes"


# --- The three cases ----------------------------------------------------------------------------------------------------

def unapproved_binding(namespace: str, account: str, role: str) -> tuple[str, dict]:
    step(1, "Someone gives a ServiceAccount a permission that nobody approved")
    if uid_of(namespace, UNAPPROVED):
        kubectl("delete", "rolebinding", UNAPPROVED, "-n", namespace)
        result(f"{UNAPPROVED} was still there, from a case that did not end: deleted first")
    apply(namespace, binding(UNAPPROVED, account, namespace, role))
    uid = uid_of(namespace, UNAPPROVED)
    result(f"RoleBinding {namespace}/{UNAPPROVED} gives {role} to {account}. May it {' '.join(QUESTION)}? The cluster says: {'yes' if allowed(namespace, account) else 'no'}")

    step(2, "IDENTIVYR reads the cluster and compares it with the approved state")
    discover_cluster()
    evaluate()
    finding = finding_of(uid)
    if finding["change"] != "OPENED" or finding["document"]["detail"]["approved"] is not None:
        raise DemoError(f"the finding is {finding['change']}, expected a new one about a RoleBinding that nobody approved")
    result(f"new finding {finding['key'][:16]}…: this RoleBinding is not in the approved state")
    return uid, finding


def remediate(case: str, namespace: str) -> None:
    uid, finding = unapproved_binding(namespace, ACCOUNT[case], ANY_ROLE if case == "undeterminable" else ROLE)

    step(3, "A person proposes the deletion")
    operation = propose(finding)
    follow(operation, lambda now: now["state"] == "SUBMITTED", "the authority did not take the proposal", 60)
    result(f"operation {operation}, written by the core from what it observed. It gives no right to anybody")

    step(4, "Two people decide")
    decision(operation, ("PENDING_APPROVAL", "APPROVED"), f"{REQUESTER} confirms the request")
    result("confirmed by the requester")
    decision(operation, ("APPROVED",), f"{APPROVER} reads it and approves")
    result("approved by a second person")

    step(5, "The executor deletes the RoleBinding")
    execute()
    outcome = follow(operation, lambda now: now["state"] == "VERIFYING", "the core did not learn the outcome", 60)["outcome"]
    if outcome != "APPLIED":
        raise DemoError(f"the executor reported {outcome}, expected a deletion that the cluster acknowledged")
    result("one attempt, outcome APPLIED: the cluster acknowledged the deletion. The core says VERIFYING: this is not a result yet")

    step(6, "The result is verified")
    time.sleep(CLOCK_MARGIN + 1)
    verify()
    result("the access verifier asked the cluster about every permission that the core listed before the deletion")
    discover_cluster()
    result("the read plane read the cluster again")
    end_state = follow(operation, lambda now: now["state"] == "CLOSED", "the core did not conclude", 60)
    evidence = end_state["evidence"] or {}
    for condition, answer in evidence.get("conditions", {}).items():
        result(f"{condition}: {answer}")
    for path in evidence.get("stillGivenBy", []):
        result(f"still given by {path}")
    for gap in evidence.get("gaps", []):
        result(f"not everything could be asked: {gap}")
    result(f"conclusion of the core: {end_state['conclusion']}")
    if end_state["conclusion"] != CONCLUSION[case]:
        raise DemoError(f"this is not the result that the case shows: {CONCLUSION[case]}")

    step(7, "IDENTIVYR compares the cluster with the approved state again")
    evaluate()
    if finding_of(uid)["change"] != "CLOSED_ABSENT":
        raise DemoError("the finding was not closed")
    result("finding closed: a complete reading no longer has that RoleBinding")

    say("\nResult: " + {
        "successful": "the RoleBinding is gone and the access with it.",
        "access-remains": f"the deletion worked and the access is still there. {APPROVED}, an approved RoleBinding, gives the same role to the\n"
                          "same ServiceAccount. A deleted object is not a removed access: this is why the verifier asks the cluster about the access.",
        "undeterminable": f"the RoleBinding is gone. Its role allowed every verb, and nobody can list every verb to ask about it: the product\n"
                          "says that it does not know whether all of the access is gone, and does not call it verified."}[case])


def run(case: str) -> None:
    if not ready(CORE_PORT) or not ready(AUTHORITY_PORT) or not PRIVATE.is_dir():
        raise DemoError("the core and the authority are not running: run 'demo.py start' first")
    remediate(case, settings()["namespaces"].split(",")[0])


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    actions = parser.add_subparsers(dest="action", required=True)
    actions.add_parser("start")
    actions.add_parser("run").add_argument("case", choices=list(ACCOUNT))
    actions.add_parser("stop")
    arguments = parser.parse_args()
    try:
        {"start": start, "stop": stop, "run": lambda: run(arguments.case)}[arguments.action]()
    except (DemoError, OSError) as problem:
        say(f"\nNOT COMPLETED: {problem}")
        return 1
    except KeyboardInterrupt:
        say("\nNOT COMPLETED: interrupted")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
