"""Checks the merged contracts against documents and grants made by gate.hostile, valid and altered.

  python3 -m gate.contracts              the merged classes
  python3 -m gate.contracts --negative   copies of them with one check removed at a time, which must be noticed
"""

import base64
import json
import os
import re
import shutil
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor

from . import hostile, pki
from .cluster import work
from .doubles.verifier import outcome

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BACKEND = os.path.normpath(os.path.join(HERE, "..", "..", "backend"))
NOW = 1_798_020_600
# RFC 8037, appendix A: a published test key, never one of ours.
RFC8037 = bytes.fromhex("302e020100300506032b657004220420" "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
BINDING = {"metadata": {"namespace": "payments", "name": 'ci"deploy\\<b>:admin', "uid": "d0a80001-0000-4000-8000-000000000002"},
           "roleRef": {"kind": "ClusterRole", "name": "system:edit"}, "subjects": [{"namespace": "ci", "name": "deployer.v2"}]}


def jdk(tool: str) -> str:
    return os.path.join(os.environ["JAVA_HOME"], "bin", tool) if "JAVA_HOME" in os.environ else tool


def java(*arguments: str, lines: list[str] | None = None, classes: str | None = None) -> list[str]:
    path = classes or os.pathsep.join(f"{BACKEND}/modules/{m}/target/classes" for m in ("approval", "remediation"))
    command = [jdk("java"), "-cp", path,
               f"{HERE}/contract/ContractRunner.java", *arguments]
    done = subprocess.run(command, input="".join(l + "\n" for l in lines or []), capture_output=True, text=True)
    if done.returncode != 0:
        raise RuntimeError(done.stderr[-2000:])
    return done.stdout.splitlines()


def fixed_vector(name: str) -> str:
    source = open(f"{BACKEND}/modules/approval/src/test/java/io/identivyr/approval/Fixtures.java", encoding="ascii").read()
    literal = re.search(rf"String {name} =(.*?);\n", source, re.S).group(1)
    return "".join(json.loads(part) for part in re.findall(r'"(?:[^"\\]|\\.)*"', literal))


LAST = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"


def document() -> dict:
    return hostile.operation("c0a80001-0000-4000-8000-000000000001", BINDING, NOW,
                             operationId="6f1c2a34-5b6d-4e7f-8a90-b1c2d3e4f506", finding="G03:kind-lab:0001", source="kubernetes-lab",
                             createdAt=1_798_020_000, expiresAt=1_798_106_400)


def altered_documents(good: dict) -> dict[str, bytes]:
    """Every one must be refused when it is read, whatever grant comes with it."""
    raw = hostile.canonical(good)
    out = {
        "keys in another order": json.dumps(dict(reversed(good.items())), separators=(",", ":")).encode(),
        "whitespace": json.dumps(good, sort_keys=True).encode(),
        "newline at the end": raw + b"\n",
        "second document at the end": raw + raw,
        "repeated key, same value": raw[:-1] + b',"uid":"' + good["uid"].encode() + b'"}',
        "repeated key, other value first": raw.replace(b'"uid":', b'"uid":"other","uid":'),
        "needless escape": raw.replace(b"payments", b"\\u0070ayments"),
        "field too many, in its sorted place": hostile.canonical({**good, "command": "delete --all"}),
        "field too many, last": hostile.canonical({**good, "zone": "x"}),
        "another schema": hostile.canonical({**good, "schema": "identivyr.operation/2"}),
        "another type": hostile.canonical({**good, "type": "kubernetes.role-binding.create"}),
        "list of subjects": hostile.canonical({**good, "serviceAccountName": ["a", "b"]}),
        "UID null": hostile.canonical({**good, "uid": None}),
        "UID empty": hostile.canonical({**good, "uid": ""}),
        "time as text": hostile.canonical({**good, "expiresAt": "1798106400"}),
        "time with a fraction": hostile.canonical({**good, "expiresAt": 1798106400.5}),
        "time negative": hostile.canonical({**good, "createdAt": -1}),
        "time with leading zero": raw.replace(b'"createdAt":1798', b'"createdAt":01798'),
        "time beyond 2^53": hostile.canonical({**good, "expiresAt": 2**60}),
        "expiry before creation": hostile.canonical({**good, "expiresAt": good["createdAt"] - 1}),
        "operation identifier in capitals": hostile.canonical({**good, "operationId": good["operationId"].upper()}),
        "operation identifier shortened": hostile.canonical({**good, "operationId": "1-2-3-4-5"}),
        "namespace with a path": hostile.canonical({**good, "namespace": "a/../kube-system"}),
        "name with a path": hostile.canonical({**good, "name": "../../secrets/x"}),
        "name with an encoded slash": hostile.canonical({**good, "name": "a%2fb"}),
        "name with a query": hostile.canonical({**good, "name": "a/b?dryRun=All"}),
        "name with a line break": hostile.canonical({**good, "name": "a\nb"}),
        "name that looks alike (Cyrillic)": json.dumps({**good, "name": "\u0430dmin"}, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(),
        "role kind unknown": hostile.canonical({**good, "roleKind": "role"}),
        "executor outside the form": hostile.canonical({**good, "executor": "https://identivyr.lab/executor"}),
        "too large": hostile.canonical({**good, "name": "a" * 9000}),
        "empty": b"", "not an object": b"[]", "byte order mark": b"\xef\xbb\xbf" + raw,
    }
    for key in good:
        out[f"without {key}"] = hostile.canonical({k: v for k, v in good.items() if k != key})
    return out


def valid_changes(good: dict) -> dict[str, dict]:
    """Documents that read well but are not the approved one: the grant must not cover them."""
    other = {
        "operationId": "6f1c2a34-5b6d-4e7f-8a90-b1c2d3e4f507", "requester": hostile.APPROVER, "finding": "G03:kind-lab:0002",
        "source": "other", "clusterUid": "c0a80001-0000-4000-8000-000000000009", "namespace": "payment", "name": "x", "uid": "x",
        "roleKind": "Role", "roleName": "view", "serviceAccountNamespace": "cd", "serviceAccountName": "deployer",
        "createdAt": good["createdAt"] + 1, "expiresAt": good["expiresAt"] + 1,
    }
    return {f"another {k}": {**good, k: v} for k, v in other.items()}


def grants(good: dict, key, other_key) -> list[tuple[str, int, str, bytes, str]]:
    """Name, verifier's time, token, document, expected answer."""
    raw = hostile.canonical(good)
    claims = hostile.claims(raw, "0b9e7c52-1111-4222-8333-444455556666", 1, NOW)
    valid = hostile.token(key, claims)
    head, body, signature = valid.split(".")

    def signed(**changes) -> str:
        return hostile.token(key, {**claims, **changes})

    def header(**changes) -> str:
        return hostile.token(key, claims, {**hostile.HEADER, **changes})

    out = [
        ("valid", NOW, valid, raw, "ACCEPTED"),
        # The verifier's clock may be 10 s from the authority's, so every end counts 10 s earlier.
        ("valid, last second", NOW + 49, valid, raw, "ACCEPTED"),
        ("10 s before its end", NOW + 50, valid, raw, "EXPIRED"),
        ("valid, clock 10 s behind", NOW - 10, valid, raw, "ACCEPTED"),
        ("at its end", NOW + 60, valid, raw, "EXPIRED"),
        ("long expired", NOW + 86_000, valid, raw, "EXPIRED"),
        ("clock 11 s behind", NOW - 11, valid, raw, "NOT_YET_VALID"),
        ("other key, pinned identifier", NOW, hostile.token(other_key, claims), raw, "BAD_SIGNATURE"),
        ("other key, unknown identifier", NOW, hostile.token(other_key, claims, {**hostile.HEADER, "kid": "grant-2"}), raw, "UNKNOWN_KEY"),
        ("no algorithm", NOW, hostile.unsigned(claims), raw, "MALFORMED"),
        ("no signature", NOW, f"{head}.{body}.", raw, "BAD_SIGNATURE"),
        ("signature cut", NOW, f"{head}.{body}.{signature[:40]}", raw, "BAD_SIGNATURE"),
        ("key carried in the header", NOW, header(jwk="x"), raw, "MALFORMED"),
        ("algorithm EdDSA", NOW, header(alg="EdDSA"), raw, "MALFORMED"),
        ("algorithm HS256", NOW, header(alg="HS256"), raw, "MALFORMED"),
        ("type of another token", NOW, header(typ="JWT"), raw, "MALFORMED"),
        ("two parts", NOW, f"{head}.{body}", raw, "MALFORMED"),
        ("four parts", NOW, valid + ".x", raw, "MALFORMED"),
        ("padding", NOW, valid + "==", raw, "MALFORMED"),
        # 64 bytes leave four bits of the last character unused: another character, the same signature.
        ("same signature, other text", NOW, valid[:-1] + LAST[LAST.index(valid[-1]) + 1], raw, "MALFORMED"),
        ("empty", NOW, "", raw, "MALFORMED"),
        ("another executor", NOW, signed(aud=hostile.OTHER_EXECUTOR), raw, "WRONG_EXECUTOR"),
        ("another issuer", NOW, signed(iss="spiffe://identivyr.lab/core"), raw, "WRONG_ISSUER"),
        ("one hour", NOW, signed(exp=NOW + 3600), raw, "MALFORMED"),
        ("61 seconds", NOW, signed(exp=NOW + 61), raw, "MALFORMED"),
        ("end before start", NOW, signed(exp=NOW - 1), raw, "MALFORMED"),
        ("self-approved", NOW, signed(approver=claims["requester"]), raw, "MALFORMED"),
        ("attempt 0", NOW, signed(attempt=0), raw, "MALFORMED"),
        ("attempt 11", NOW, signed(attempt=11), raw, "MALFORMED"),
        ("claim too many", NOW, signed(admin="true"), raw, "MALFORMED"),
        ("requester other than the document's", NOW, signed(requester="99999999-dddd-4eee-8fff-444444444444"), raw, "OPERATION_MISMATCH"),
        ("operation identifier other than the document's", NOW, signed(op_id="6f1c2a34-5b6d-4e7f-8a90-b1c2d3e4f507"), raw, "OPERATION_MISMATCH"),
    ]
    for name, value in (("jti", "0b9e7c52-1111-4222-8333-444455556667"), ("exp", NOW + 59), ("approver", "x"), ("attempt", 2),
                        ("op_digest", "0" * 64)):
        out.append((f"{name} altered after the signature", NOW, hostile.tampered(valid, **{name: value}), raw, "BAD_SIGNATURE"))
    for name, values in valid_changes(good).items():
        out.append((f"for a document with {name}", NOW, valid, hostile.canonical(values), "OPERATION_MISMATCH"))
    elsewhere = hostile.canonical({**good, "executor": hostile.OTHER_EXECUTOR})
    out.append(("document for another executor", NOW, hostile.token(key, hostile.claims(elsewhere, claims["jti"], 1, NOW)), elsewhere, "WRONG_EXECUTOR"))
    for name, end, expected in (("operation expired", NOW, "OPERATION_EXPIRED"), ("operation that ends in 10 s", NOW + 10, "OPERATION_EXPIRED"),
                                ("operation that ends in 11 s", NOW + 11, "ACCEPTED")):
        late = hostile.canonical({**good, "expiresAt": end})
        out.append((name, NOW, hostile.token(key, hostile.claims(late, claims["jti"], 1, NOW)), late, expected))
    return out


# One check taken out of the merged source at a time: file, text, replacement.
VERIFIER, JSON, GRANT, DOCUMENT, RULES = "GrantVerifier", "CanonicalJson", "ExecutionGrant", "RoleBindingDeletion", "Rules"
REMOVED = {
    "signature": (VERIFIER, "if (!verify(key, (parts[0]", "if (false && !verify(key, (parts[0]"),
    "header": (VERIFIER, "if (!Arrays.equals(header, ", "if (false && !Arrays.equals(header, "),
    "one form of base64url": (VERIFIER, "if (!GrantSigner.encode(bytes).equals(part))", "if (false)"),
    "issuer": (VERIFIER, "if (!grant.issuer().equals(issuer))", "if (false)"),
    "executor of the grant": (VERIFIER, "!grant.executor().equals(executor) || ", ""),
    "executor of the document": (VERIFIER, " || !operation.executor().equals(executor)", ""),
    "start": (VERIFIER, "if (grant.issuedAt().isAfter(latest))", "if (false)"),
    "end": (VERIFIER, "if (!latest.isBefore(grant.expiresAt()))", "if (false)"),
    "last second of the end": (VERIFIER, "if (!latest.isBefore(grant.expiresAt()))", "if (latest.isAfter(grant.expiresAt()))"),
    "late clock at the end": (VERIFIER, "if (!latest.isBefore(grant.expiresAt()))", "if (!now.isBefore(grant.expiresAt()))"),
    "late clock at the end of the operation": (VERIFIER, "if (!latest.isBefore(operation.expiresAt()))", "if (!now.isBefore(operation.expiresAt()))"),
    "digest": (VERIFIER, "!grant.operationDigest().equals(operation.digest()) || ", ""),
    "operation identifier": (VERIFIER, "!grant.operationId().equals(operation.operationId())", "false"),
    "requester": (VERIFIER, "!grant.requester().equals(operation.requester())", "false"),
    "end of the operation": (VERIFIER, "if (!latest.isBefore(operation.expiresAt()))", "if (false)"),
    "canonical form": (JSON, "if (!Arrays.equals(write(values), bytes))", "if (false)"),
    "size": (JSON, "bytes.length > MAX_BYTES", "false"),
    "claims": (GRANT, "if (!v.keySet().equals(CLAIMS))", "if (false)"),
    "two people": (GRANT, "if (approver.equals(requester))", "if (false)"),
    "attempt number": (GRANT, "if (attempt < 1 || attempt > MAX_ATTEMPTS)", "if (false)"),
    "lifetime": (GRANT, " || Duration.between(issuedAt, expiresAt).compareTo(MAX_LIFETIME) > 0", ""),
    "fields": (DOCUMENT, "!v.keySet().equals(KEYS) || ", ""),
    "schema": (DOCUMENT, "!SCHEMA.equals(v.get(\"schema\")) || ", ""),
    "type": (DOCUMENT, " || !TYPE.equals(v.get(\"type\"))", ""),
    "expiry after creation": (DOCUMENT, "if (!expiresAt.isAfter(createdAt))", "if (false)"),
    "one form of UUID": (RULES, "if (id.toString().equals(value))", "if (true)"),
    "pattern of each field": (RULES, "if (value == null || !pattern.matcher(value).matches())", "if (value == null)"),
}

EQUIVALENT = {"size": "the longest document whose fields are all valid is far below the limit: the limit saves work, it decides nothing"}


def negative() -> int:
    """Every removed check must change at least one answer."""
    _, lines, expected = inputs()
    base = work() / "contracts" / "negative"
    shutil.rmtree(base, ignore_errors=True)

    def attempt(item: tuple) -> tuple[str, list[str]]:
        index, (name, (file, text, replacement)) = item
        sources, classes = base / str(index) / "src", base / str(index) / "classes"
        for module in ("approval", "remediation"):
            shutil.copytree(f"{BACKEND}/modules/{module}/src/main/java", sources, dirs_exist_ok=True)
        path = sources / "io/identivyr/approval" / f"{file}.java"
        source = path.read_text()
        if source.count(text) != 1:
            raise RuntimeError(f"'{text}' is not in {file} exactly once: the source has changed, so must this list")
        path.write_text(source.replace(text, replacement))
        subprocess.run([jdk("javac"), "-d", str(classes), *map(str, sources.rglob("*.java"))], check=True, capture_output=True)
        answers = dict(line.split("\t", 1) for line in java(lines=lines, classes=str(classes)))
        return name, [n for n, a in expected.items() if answers.get(n) != a]

    missed = 0
    with ThreadPoolExecutor(3) as pool:
        for name, noticed in pool.map(attempt, enumerate(REMOVED.items())):
            if name in EQUIVALENT:
                missed += bool(noticed)
                print(f"{'FAIL' if noticed else 'ok  '} without the check of the {name}: no answer changes, as expected: {EQUIVALENT[name]}")
                continue
            missed += not noticed
            print(f"ok   without the check of the {name}: {len(noticed)} answers change, first '{noticed[0]}'" if noticed
                  else f"FAIL without the check of the {name}: no answer changes")
    shutil.rmtree(base)
    print(f"{'FAIL' if missed else 'ok  '} {len(REMOVED)} checks removed one at a time, {len(EQUIVALENT)} equivalent, {missed} not noticed")
    return 1 if missed else 0


def inputs() -> tuple[dict, list[str], dict[str, str]]:
    """What we make of the fixed vectors, the questions for the merged classes, and the answers expected."""
    scratch = work() / "contracts"
    scratch.mkdir(mode=0o700, exist_ok=True)
    pem = b"-----BEGIN PRIVATE KEY-----\n" + base64.b64encode(RFC8037) + b"\n-----END PRIVATE KEY-----\n"
    key, other_key = pki.SigningKey(scratch / "rfc8037.key", pem), pki.SigningKey(scratch / "other.key")
    good = document()
    raw = hostile.canonical(good)
    grant = hostile.token(key, hostile.claims(raw, "0b9e7c52-1111-4222-8333-444455556666", 1, NOW))
    vectors = {"DOCUMENT": raw.decode(), "DIGEST": hostile.digest(raw), "GRANT": grant}

    b64 = lambda data: base64.b64encode(data).decode()
    lines, expected = [], {}

    def ask(name: str, fields: list[str], answer: str) -> None:
        assert name not in expected
        expected[name] = answer
        lines.append("\t".join([fields[0], name, *fields[1:]]))

    ask("document: valid", ["document", b64(raw)], f"ACCEPTED {hostile.digest(raw)}")
    for name, values in valid_changes(good).items():
        data = hostile.canonical(values)
        ask(f"document: {name}", ["document", b64(data)], f"ACCEPTED {hostile.digest(data)}")
    for name, data in altered_documents(good).items():
        ask(f"document: {name}", ["document", b64(data)], "REFUSED")
    public = b64(pki.openssl("pkey", "-pubin", "-in", str(key.public), "-outform", "DER"))
    for name, now, value, data, answer in grants(good, key, other_key):
        ask(f"grant: {name}", ["grant", public, str(now), value, b64(data)], answer)
    return vectors, lines, expected


def main() -> int:
    vectors, lines, expected = inputs()
    failures = 0

    def check(name: str, got, wanted) -> None:
        nonlocal failures
        if got != wanted:
            failures += 1
            print(f"FAIL {name}: expected {wanted}, got {got}")

    for name, value in vectors.items():
        check(f"fixed vector {name}", value, fixed_vector(name))
    answers = dict(line.split("\t", 1) for line in java(lines=lines))
    for name, answer in expected.items():
        check(name, answers.get(name), answer)
    combinations = [line.split("\t")[1:] for line in java("rules") if line.startswith("verify")]
    check("combinations of the verification", len(combinations), 27)
    for *statuses, merged in combinations:
        check(f"verification of {statuses} by the double", outcome(*statuses), merged)
    refused = sum(not a.startswith("ACCEPTED") for a in expected.values())
    print(f"{'FAIL' if failures else 'ok  '} contracts: 3 fixed vectors reproduced; {len(expected)} inputs, {refused} to be refused; {failures} disagreements")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(negative() if sys.argv[1:] == ["--negative"] else main())
