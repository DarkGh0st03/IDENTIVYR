"""An executor written from the contracts, as a real process:  python3 -m gate.doubles.executor CONFIG [FAULT]

FAULT names one deliberate mistake (FAULTS below). Without it, the process follows the merged contracts, with the
stricter reading where they are silent: see docs/08-engineering/m4-d-security-gate.md.
"""

import json
import os
import re
import sqlite3
import ssl
import sys
import time
import uuid
from http.client import HTTPSConnection
from pathlib import Path
from urllib.parse import quote, urljoin, urlsplit

from .. import hostile, pki

FAULTS = {
    "signature-not-checked": "a grant is believed whoever signed it",
    "unknown-key-accepted": "a key that is not pinned is good enough",
    "algorithm-from-token": "a grant that says alg none needs no signature",
    "executor-not-checked": "a grant for another executor is used",
    "issuer-not-checked": "a grant of another issuer is used",
    "expiry-not-checked": "an expired grant is used",
    "future-accepted": "a grant from the future is used",
    "lifetime-not-checked": "a grant may last as long as it says",
    "digest-not-checked": "the document is not compared with the grant",
    "document-form-not-checked": "a document that is not canonical is read",
    "unknown-fields-ignored": "a field nobody knows is ignored",
    "operation-expiry-not-checked": "an expired operation is carried out",
    "expiry-not-checked-again": "the time is checked at the start only",
    "used-grant-accepted": "a grant works more than once",
    "concluded-repeated": "a concluded operation is tried again",
    "ledger-digest-not-checked": "one operation identifier may change its target",
    "uid-not-compared": "a binding of the same name is good enough",
    "role-not-compared": "the role is not compared with the document",
    "subjects-not-compared": "the subjects are not compared with the document",
    "subject-namespace-not-compared": "ServiceAccounts of one name are the same in every namespace",
    "cluster-not-compared": "any cluster will do",
    "no-preconditions": "the deletion carries no preconditions",
    "uid-precondition-only": "the deletion does not carry the resourceVersion",
    "one-person-accepted": "a grant whose approver is its requester is used",
    "requester-not-compared": "the requester of the grant is not compared with the document's",
    "role-kind-not-compared": "a Role and a ClusterRole of one name are the same",
    "preconditions-from-second-read": "the binding is compared on one read, its version taken from the next",
    "finalizer-not-read": "a binding held by a finalizer is deleted like any other",
    "denied-read-is-absent": "403 means that the binding is not there",
    "broken-read-is-absent": "a body cut short means that the binding is not there",
    "any-404-is-absent": "404 means that the binding is not there, whoever says it",
    "no-protected-list": "whatever is approved is deleted",
    "settings-believed": "any namespace can be made a covered one",
    "subject-not-protected": "only the binding's own name is compared with the protected ones",
    "protection-not-read": "the namespaces that the settings protect are not protected",
    "unknown-settings-ignored": "a setting that nobody knows, or that is no namespace, is ignored",
    "grant-not-confirmed": "the authority is not asked again just before the deletion",
    "halt-ignored": "the local halt is looked at when starting only",
    "lost-ledger-means-unused": "a grant that the ledger does not know was never used",
    "gateway-error-is-failure": "an answer 5xx to the deletion means NOT_APPLIED",
    "absent-after-conflict-is-applied": "409, then an absent binding, means APPLIED",
    "conflict-is-success": "409 means APPLIED",
    "absent-is-applied": "404 or an absent binding means APPLIED",
    "error-is-absent": "a failed read means that the binding is not there",
    "timeout-is-success": "no answer means APPLIED",
    "timeout-is-failure": "no answer means NOT_APPLIED, without looking",
    "retry-without-looking": "after no answer the deletion is sent again",
    "unknown-becomes-applied": "an absent binding after a lost answer means APPLIED",
    "replaced-is-changed": "a new binding after a lost answer means that nothing was changed",
    "no-wait-before-not-applied": "a binding that is still there means NOT_APPLIED at once",
    "other-cluster-settles": "an unknown outcome is settled by whichever cluster answers",
    "ledger-after-call": "the ledger is written after the deletion",
    "ledger-failure-ignored": "without a ledger it goes on in memory",
    "claim-not-atomic": "two processes can claim one operation",
    "redirect-followed": "a redirect is followed, with the token",
    "certificate-not-checked": "any certificate of the cluster will do",
    "secrets-logged": "requests are logged whole",
    "report-once": "a report that got no answer is not sent again",
}

config = json.loads(Path(sys.argv[1]).read_text())
fault = sys.argv[2] if len(sys.argv) > 2 else None
if fault and fault not in FAULTS:
    sys.exit(f"unknown fault {fault}")


def wrong(name: str) -> bool:
    assert name in FAULTS
    return fault == name


def log(text: str) -> None:
    print(f"{time.time():.3f} {text}", flush=True)


class NoAnswer(Exception):
    """The request may or may not have had its effect."""


class NotSent(Exception):
    """The connection could not be made: the request had no effect."""


def request(url: str, context: ssl.SSLContext, method: str, path: str, body=None, headers=None, timeout=1.0):
    address = urlsplit(url)
    connection = HTTPSConnection(address.hostname, address.port, context=context, timeout=timeout)
    try:
        try:
            connection.connect()
        except OSError as e:
            raise NotSent(type(e).__name__) from None
        try:
            connection.request(method, path, None if body is None else json.dumps(body), {"Content-Type": "application/json", **(headers or {})})
            answer = connection.getresponse()
            return answer.status, answer.read(), answer.headers
        except Exception as e:
            raise NoAnswer(type(e).__name__) from None
    finally:
        connection.close()


class Channel:
    """The authority's channel. PROVISIONAL, as doubles/authority.py says."""

    def __init__(self):
        self.context = ssl.create_default_context(cafile=config["authority_ca"])
        self.context.load_cert_chain(config["client"])

    def _call(self, method, path, body=None):
        status, raw, _ = request(config["authority"], self.context, method, "/service/v1" + path, body)
        return status, json.loads(raw or b"{}")

    def work(self):
        return self._call("GET", "/work")[1]["operations"]

    def grant(self, operation, jti):
        return self._call("PUT", f"/operations/{operation}/attempts/{jti}")

    def report(self, operation, jti, outcome):
        return self._call("PUT", f"/operations/{operation}/attempts/{jti}/outcome", {"outcome": outcome})[0]


class Target:

    def __init__(self):
        self.context = ssl.create_default_context(cafile=config["cluster_ca"])
        if wrong("certificate-not-checked"):
            self.context.check_hostname, self.context.verify_mode = False, ssl.CERT_NONE
        self.token = Path(config["token"]).read_text()

    def _call(self, method, path, body=None):
        headers = {"Authorization": f"Bearer {self.token}"}
        if wrong("secrets-logged"):
            log(f"{method} {path} {headers}")
        status, raw, answered = request(config["cluster"], self.context, method, path, body, headers, config["timeout"])
        if wrong("redirect-followed") and status in (301, 302, 307, 308):
            to = urlsplit(urljoin(config["cluster"], answered["Location"]))
            status, raw, _ = request(f"https://{to.netloc}", self.context, method, to.path, body, headers, config["timeout"])
        try:
            return status, json.loads(raw)
        except ValueError:
            return status, None

    def read(self, operation):
        """The cluster's UID, and the binding: a dict, or None only if the cluster says that there is none."""
        status, namespace = self._call("GET", "/api/v1/namespaces/kube-system")
        if status != 200 or not namespace:
            raise NotSent(f"cluster identity {status}")
        status, binding = self._call("GET", self._path(operation))
        if status == 200 and binding and binding.get("kind") == "RoleBinding":
            return namespace["metadata"]["uid"], binding
        if status == 404 and binding and binding.get("kind") == "Status":
            return namespace["metadata"]["uid"], None
        if wrong("denied-read-is-absent") and status == 403 or wrong("broken-read-is-absent") and status == 200 \
                or wrong("any-404-is-absent") and status == 404:
            return namespace["metadata"]["uid"], None
        if wrong("error-is-absent"):
            return namespace["metadata"]["uid"], None
        raise NotSent(f"binding {status}")

    def delete(self, operation, preconditions):
        body = {"apiVersion": "v1", "kind": "DeleteOptions"}
        if preconditions:
            body["preconditions"] = preconditions
        return self._call("DELETE", self._path(operation), body)

    @staticmethod
    def _path(operation):
        return (f"/apis/rbac.authorization.k8s.io/v1/namespaces/{quote(operation['namespace'], safe='')}"
                f"/rolebindings/{quote(operation['name'], safe='')}")


class Ledger:

    def __init__(self):
        path = config["ledger"]
        if wrong("ledger-failure-ignored"):
            path = ":memory:"
        self.db = sqlite3.connect(path, isolation_level=None, timeout=5)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA synchronous=FULL")
        self.db.execute("CREATE TABLE IF NOT EXISTS attempt (jti TEXT PRIMARY KEY, operation TEXT, digest TEXT, document TEXT, "
                        "state TEXT, sent REAL, reported TEXT, position INTEGER)")

    def of(self, operation):
        return self.db.execute("SELECT * FROM attempt WHERE operation=? ORDER BY position", (operation,)).fetchall()

    def get(self, jti):
        return self.db.execute("SELECT * FROM attempt WHERE jti=?", (jti,)).fetchone()

    def all(self):
        return self.db.execute("SELECT * FROM attempt ORDER BY position").fetchall()

    def claim(self, jti, operation, digest, document) -> bool:
        atomic = not wrong("claim-not-atomic")
        if atomic:
            self.db.execute("BEGIN IMMEDIATE")
        try:
            before, known = self.of(operation), self.get(jti)
            if not atomic:
                time.sleep(0.4)
            allowed = all(b["state"] == "NOT_APPLIED" for b in before) or wrong("concluded-repeated")
            allowed &= all(b["digest"] == digest for b in before) or wrong("ledger-digest-not-checked")
            allowed &= len(before) < config["attempts"]
            allowed &= known is None
            if allowed:
                self.db.execute(("INSERT OR REPLACE INTO attempt" if not atomic else "INSERT INTO attempt")
                                + " VALUES (?,?,?,?,'CLAIMED',NULL,NULL,(SELECT count(*) FROM attempt))",
                                (jti, operation, digest, document))
            return allowed
        finally:
            if atomic:
                self.db.execute("COMMIT")

    def adopt(self, jti, operation, digest, document):
        self.db.execute("INSERT INTO attempt VALUES (?,?,?,?,'UNKNOWN',?,NULL,(SELECT count(*) FROM attempt))",
                        (jti, operation, digest, document, time.time()))

    def move(self, jti, state, **more):
        self.db.execute("UPDATE attempt SET state=?, sent=coalesce(?, sent) WHERE jti=?", (state, more.get("sent"), jti))
        log(f"{jti} {state}")

    def reported(self, jti, outcome):
        self.db.execute("UPDATE attempt SET reported=? WHERE jti=?", (outcome, jti))


FIELDS = {"schema", "type", "operationId", "requester", "executor", "finding", "source", "clusterUid", "namespace", "name", "uid",
          "roleKind", "roleName", "serviceAccountNamespace", "serviceAccountName", "createdAt", "expiresAt"}


class Refused(Exception):
    pass


def read_document(raw: bytes) -> dict:
    values = json.loads(raw)
    if hostile.canonical(values) != raw and not wrong("document-form-not-checked"):
        raise Refused("document is not canonical")
    if set(values) != FIELDS and not wrong("unknown-fields-ignored"):
        raise Refused("document has other fields")
    if values["type"] != "kubernetes.role-binding.delete" or values["schema"] != "identivyr.operation/1":
        raise Refused("another operation")
    return values


def verify(token: str, raw: bytes, operation: dict, jti: str) -> dict:
    head, body, signature = token.split(".")
    header, claims = json.loads(hostile.unb64(head)), json.loads(hostile.unb64(body))
    checked = not wrong("signature-not-checked") and not (wrong("algorithm-from-token") and header["alg"] == "none") \
        and not (wrong("unknown-key-accepted") and header["kid"] != hostile.KEY_ID)
    if checked:
        if header != hostile.HEADER:
            raise Refused("header")
        # One file for each process: two executors may run side by side.
        key = Path(config["ledger"] + f".{os.getpid()}.pub")
        key.write_bytes(Path(config["public_key"]).read_bytes())
        if not pki.verify(key, f"{head}.{body}".encode(), hostile.unb64(signature)):
            raise Refused("signature")
    now = time.time()
    if claims["iss"] != hostile.AUTHORITY and not wrong("issuer-not-checked"):
        raise Refused("issuer")
    if (claims["aud"] != hostile.EXECUTOR or operation["executor"] != hostile.EXECUTOR) and not wrong("executor-not-checked"):
        raise Refused("executor")
    if claims["iat"] > now + 30 and not wrong("future-accepted"):
        raise Refused("not yet valid")
    if claims["exp"] - claims["iat"] > 60 and not wrong("lifetime-not-checked"):
        raise Refused("lifetime")
    if now >= claims["exp"] and not wrong("expiry-not-checked"):
        raise Refused("expired")
    if (claims["op_digest"] != hostile.digest(raw) or claims["op_id"] != operation["operationId"]) and not wrong("digest-not-checked") \
            and not wrong("document-form-not-checked"):
        raise Refused("another document")
    if now >= operation["expiresAt"] and not wrong("operation-expiry-not-checked"):
        raise Refused("operation expired")
    if claims["approver"] == claims["requester"] and not wrong("one-person-accepted"):
        raise Refused("one person")
    if claims["requester"] != operation["requester"] and not wrong("requester-not-compared"):
        raise Refused("another requester")
    if claims["jti"] != jti and not wrong("used-grant-accepted"):
        raise Refused("grant of another attempt")
    return claims


PROTECTED, NAMESPACE = ("identivyr", "kube-"), "[a-z0-9]([a-z0-9-]*[a-z0-9])?"
PROTECTION = "kubernetes.protected-namespaces"


def also_protected() -> list[str]:
    text = config.get("settings", {}).get(PROTECTION)
    return [] if text is None or wrong("protection-not-read") else text.split(",")


def protected(operation: dict) -> bool:
    names = [operation["namespace"], operation["name"]]
    if not wrong("subject-not-protected"):
        names += operation["roleName"], operation["serviceAccountNamespace"], operation["serviceAccountName"]
    return not wrong("no-protected-list") and (operation["namespace"] not in config["covered"]
                                               or any(n.startswith(PROTECTED) for n in names)
                                               or operation["serviceAccountNamespace"] in also_protected())


def compare(operation: dict, cluster_uid: str, binding: dict | None) -> str:
    if cluster_uid != operation["clusterUid"] and not wrong("cluster-not-compared"):
        return "CLUSTER"
    if binding is None:
        return "ABSENT"
    if binding["metadata"]["uid"] != operation["uid"] and not wrong("uid-not-compared"):
        return "REPLACED"
    if (operation["roleKind"] if wrong("role-kind-not-compared") else binding["roleRef"]["kind"], binding["roleRef"]["name"]) != (operation["roleKind"], operation["roleName"]) and not wrong("role-not-compared"):
        return "CHANGED"
    subject = {"kind": "ServiceAccount", "namespace": operation["serviceAccountNamespace"], "name": operation["serviceAccountName"]}
    subjects = binding.get("subjects")
    if wrong("subject-namespace-not-compared"):
        subjects = [{**s, "namespace": subject["namespace"]} for s in subjects or []]
    if subjects != [subject] and not wrong("subjects-not-compared"):
        return "CHANGED"
    return "HOLDS"


class Executor:

    def __init__(self):
        self.channel, self.target, self.ledger = Channel(), Target(), Ledger()
        for a in self.ledger.all():
            if a["state"] in ("CLAIMED", "APPLYING"):
                self.ledger.move(a["jti"], "UNKNOWN")

    def attempt(self, operation_id: str, jti: str, document: str | None = None) -> None:
        status, answer = self.channel.grant(operation_id, jti)
        if status == 409:
            if answer["error"] == "grant_ended" and wrong("lost-ledger-means-unused"):
                self.channel.report(operation_id, jti, "NOT_APPLIED")
            elif answer["error"] == "grant_ended" and document:
                # Used or not, only the cluster can say: this ledger may not be the one of that attempt.
                read_document(document.encode())
                self.ledger.adopt(jti, operation_id, hostile.digest(document.encode()), document)
            return
        if status not in (200, 201):
            return
        raw = answer["document"].encode()
        try:
            operation = read_document(raw)
            claims = verify(answer["grant"], raw, operation, jti)
        except (Refused, ValueError, KeyError) as e:
            log(f"{jti} grant refused: {e}")
            self.channel.report(operation_id, jti, "NOT_APPLIED")
            return
        if protected(operation):
            self.channel.report(operation_id, jti, "REFUSED")
            return
        if not wrong("ledger-after-call") and not self.ledger.claim(jti, operation_id, hostile.digest(raw), raw.decode()):
            log(f"{jti} not claimed")
            if self.ledger.get(jti):
                return  # Another process has this attempt: only that one can say how it ends.
            self.channel.report(operation_id, jti, "NOT_APPLIED")
            return
        self.apply(operation, jti, claims)
        if wrong("ledger-after-call"):
            self.ledger.claim(jti, operation_id, hostile.digest(raw), raw.decode())
            self.ledger.move(jti, self.result)

    def finish(self, jti: str, state: str) -> None:
        self.result = state
        self.ledger.move(jti, state)

    def apply(self, operation: dict, jti: str, claims: dict) -> None:
        try:
            cluster_uid, binding = self.target.read(operation)
        except (NotSent, NoAnswer) as e:
            log(f"{jti} read failed: {e}")
            return self.finish(jti, "NOT_APPLIED")
        found = compare(operation, cluster_uid, binding)
        if found == "ABSENT":
            return self.finish(jti, "APPLIED" if wrong("absent-is-applied") else "FOUND_ABSENT")
        if found != "HOLDS":
            return self.finish(jti, "PRECONDITION_CHANGED")
        if (binding["metadata"].get("finalizers") or binding["metadata"].get("deletionTimestamp")) and not wrong("finalizer-not-read"):
            return self.finish(jti, "REFUSED")  # The cluster would answer 200 and keep it, with its access.
        if time.time() >= claims["exp"] and not wrong("expiry-not-checked-again") and not wrong("expiry-not-checked"):
            log(f"{jti} the grant ended before the deletion")
            return self.finish(jti, "NOT_APPLIED")
        if Path(config["halt"]).exists() and not wrong("halt-ignored"):
            log(f"{jti} halted before the deletion")
            return self.finish(jti, "NOT_APPLIED")
        # A revocation or the general stop since the grant was given. No answer counts as a refusal. The end of the grant is the check above.
        try:
            confirmed = self.channel.grant(operation["operationId"], jti)[0] in (200, 201)
        except (NotSent, NoAnswer):
            confirmed = False
        if not confirmed and fault not in ("grant-not-confirmed", "expiry-not-checked-again", "expiry-not-checked"):
            log(f"{jti} the grant was withdrawn before the deletion")
            return self.finish(jti, "NOT_APPLIED")
        if wrong("preconditions-from-second-read"):
            binding = self.target.read(operation)[1]
        preconditions = {"uid": binding["metadata"]["uid"], "resourceVersion": binding["metadata"]["resourceVersion"]}
        if wrong("no-preconditions"):
            preconditions = None
        elif wrong("uid-precondition-only"):
            del preconditions["resourceVersion"]
        self.ledger.move(jti, "APPLYING", sent=time.time())
        try:
            status, answer = self.target.delete(operation, preconditions)
            if status == 200 and answer is None:
                raise NoAnswer("unreadable answer")
        except NotSent:
            return self.finish(jti, "NOT_APPLIED")
        except NoAnswer as e:
            log(f"{jti} no answer: {e}")
            if wrong("retry-without-looking"):
                try:
                    status, answer = self.target.delete(operation, preconditions)
                    return self.finish(jti, "APPLIED" if status == 200 else "UNKNOWN")
                except (NotSent, NoAnswer):
                    pass
            return self.finish(jti, "APPLIED" if wrong("timeout-is-success") else "NOT_APPLIED" if wrong("timeout-is-failure") else "UNKNOWN")
        if status == 200:
            # With a finalizer the cluster returns the object itself: accepted, but still there.
            pending = answer.get("kind") != "Status"
            return self.finish(jti, "UNKNOWN" if pending else "APPLIED")
        if status == 404:
            return self.finish(jti, "APPLIED" if wrong("absent-is-applied") else "FOUND_ABSENT")
        if status == 409:
            if wrong("conflict-is-success"):
                return self.finish(jti, "APPLIED")
            try:
                found = compare(operation, *self.target.read(operation))
            except (NotSent, NoAnswer):
                return self.finish(jti, "NOT_APPLIED")
            if found == "ABSENT" and wrong("absent-after-conflict-is-applied"):
                return self.finish(jti, "APPLIED")
            return self.finish(jti, {"HOLDS": "NOT_APPLIED", "ABSENT": "FOUND_ABSENT"}.get(found, "PRECONDITION_CHANGED"))
        self.finish(jti, "NOT_APPLIED" if 400 <= status < 500 or wrong("gateway-error-is-failure") else "UNKNOWN")

    def observe(self, entry) -> None:
        """Settles an attempt whose result is not known. The grant is not needed: nothing is changed here."""
        operation = json.loads(entry["document"])
        try:
            cluster_uid, binding = self.target.read(operation)
        except (NotSent, NoAnswer):
            return
        jti, found = entry["jti"], compare(operation, cluster_uid, binding)
        if found == "CLUSTER":
            if wrong("other-cluster-settles"):
                self.ledger.move(jti, "PRECONDITION_CHANGED")
        elif found == "ABSENT":
            self.ledger.move(jti, "APPLIED" if wrong("unknown-becomes-applied") else "FOUND_ABSENT")
        elif found == "REPLACED":
            self.ledger.move(jti, "PRECONDITION_CHANGED" if wrong("replaced-is-changed") else "FOUND_ABSENT")
        elif binding["metadata"].get("deletionTimestamp"):
            return
        elif entry["sent"] and time.time() < entry["sent"] + config["quiet"] and not wrong("no-wait-before-not-applied"):
            return  # The deletion may still be on its way.
        else:
            self.ledger.move(jti, "NOT_APPLIED" if found == "HOLDS" else "PRECONDITION_CHANGED")

    def cycle(self) -> None:
        for a in self.ledger.all():
            if a["state"] == "UNKNOWN":
                self.observe(a)
        for a in self.ledger.all():
            if a["state"] not in ("CLAIMED", "APPLYING") and a["reported"] != a["state"]:
                if wrong("report-once"):
                    self.ledger.reported(a["jti"], a["state"])
                self.channel.report(a["operation"], a["jti"], a["state"])
                self.ledger.reported(a["jti"], a["state"])
        for item in self.channel.work():
            entries = self.ledger.of(item["operationId"])
            if item["open"]:
                if not self.ledger.get(item["open"]["grantId"]):
                    self.attempt(item["operationId"], item["open"]["grantId"], item["document"])
            elif Path(config["halt"]).exists() and not wrong("halt-ignored"):
                continue
            elif all(e["state"] == "NOT_APPLIED" for e in entries) and len(entries) < config["attempts"] or wrong("concluded-repeated"):
                self.attempt(item["operationId"], str(uuid.uuid4()))


def main() -> None:
    bad = [n for n in config["covered"] if not re.fullmatch(NAMESPACE, n) or n.startswith(PROTECTED)]
    if bad and not wrong("settings-believed"):
        sys.exit(f"these cannot be covered namespaces: {bad}")
    if not wrong("unknown-settings-ignored") and (set(config.get("settings", {})) - {PROTECTION} or not all(re.fullmatch(NAMESPACE, n) for n in also_protected())):
        sys.exit("a protection setting is not known, or not valid")
    executor = Executor()
    log("ready")
    while True:
        try:
            executor.cycle()
        except (NotSent, NoAnswer) as e:
            log(f"no answer: {e}")
        time.sleep(config["poll"])


main()
