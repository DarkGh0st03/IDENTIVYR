"""Documents and grants of M4-A, valid and altered, written from docs/08-engineering/m4-operation-contracts.md.

An implementation independent of the Java one: nothing here is translated from it, and gate.contracts checks that
the two agree on every valid and every altered input.
"""

import base64
import hashlib
import json
import uuid

AUTHORITY = "spiffe://identivyr.lab/approval-authority"
EXECUTOR = "spiffe://identivyr.lab/executor/kubernetes"
OTHER_EXECUTOR = "spiffe://identivyr.lab/executor/postgresql"
REQUESTER = "11111111-aaaa-4bbb-8ccc-222222222222"
APPROVER = "33333333-dddd-4eee-8fff-444444444444"
KEY_ID = "grant-1"
HEADER = {"alg": "Ed25519", "kid": KEY_ID, "typ": "identivyr-grant+jwt"}


def canonical(values: dict) -> bytes:
    return json.dumps(values, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def digest(document: bytes) -> str:
    return hashlib.sha256(document).hexdigest()


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def operation(cluster_uid: str, binding: dict, now: int, **changes) -> dict:
    """The document for a RoleBinding as the cluster returns it."""
    subject = binding["subjects"][0]
    values = {
        "schema": "identivyr.operation/1", "type": "kubernetes.role-binding.delete",
        "operationId": str(uuid.uuid4()), "requester": REQUESTER, "executor": EXECUTOR,
        "finding": "G03:gate:0001", "source": "kubernetes-gate", "clusterUid": cluster_uid,
        "namespace": binding["metadata"]["namespace"], "name": binding["metadata"]["name"],
        "uid": binding["metadata"]["uid"], "roleKind": binding["roleRef"]["kind"], "roleName": binding["roleRef"]["name"],
        "serviceAccountNamespace": subject["namespace"], "serviceAccountName": subject["name"],
        "createdAt": now - 60, "expiresAt": now + 3600,
    }
    values.update(changes)
    return values


def claims(document: bytes, grant_id: str, attempt: int, now: int, **changes) -> dict:
    values = json.loads(document)
    out = {
        "jti": grant_id, "iss": AUTHORITY, "aud": EXECUTOR, "op_id": values["operationId"], "op_digest": digest(document),
        "requester": values["requester"], "approver": APPROVER, "attempt": attempt, "iat": now, "exp": now + 60,
    }
    out.update(changes)
    return out


def token(key, values: dict, header: dict | None = None) -> str:
    signed = b64(canonical(header or HEADER)) + "." + b64(canonical(values))
    return signed + "." + b64(key.sign(signed.encode()))


def tampered(grant: str, **changes) -> str:
    """The same signature over other claims."""
    head, body, signature = grant.split(".")
    return ".".join((head, b64(canonical({**json.loads(unb64(body)), **changes})), signature))


def unsigned(values: dict) -> str:
    return b64(canonical({**HEADER, "alg": "none"})) + "." + b64(canonical(values)) + "."
