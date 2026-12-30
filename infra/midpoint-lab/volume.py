#!/usr/bin/env python3
"""A generated midPoint, for measuring the connector and the core at a size that a real one would take hours to fill. Lab only.

  volume.py ADDRESS PORT DIRECTORY [PEOPLE ROLES]     serves https://host.docker.internal:PORT until it is stopped

It writes in DIRECTORY the certificate authority, the reader's password, connector.properties and dump.json, what
compare.py expects to be published; then the file `ready`. It answers in the form measured on midPoint 4.11.2, metadata
included, and only the six questions of the connector. Every person has an account and three assignments, each to a role with a
group: one given by somebody, one by a rule, one to a role that holds another. It says nothing about how fast midPoint is.
"""
import base64
import hashlib
import http.server
import json
import pathlib
import re
import secrets
import ssl
import subprocess
import sys

import midpoint_lab

COMMON = "http://midpoint.evolveum.com/xml/ns/public/common/"
TYPES = "http://prism.evolveum.com/xml/ns/public/types-3"
SECURITY = "http://midpoint.evolveum.com/xml/ns/public/security/"
FOUNDER = "00000000-0000-0000-0000-000000000004"
RESOURCE = "e0800000-0000-0000-0000-000000000001"
TEMPLATE = "e0800000-0000-0000-0000-000000000003"
ADMINISTRATOR = "00000000-0000-0000-0000-000000000002"
READER, READER_ROLE = "a0000000-0000-0000-0000-000000000001", "a0000000-0000-0000-0000-0000000000aa"
MADE = "2026-10-01T08:00:00.123Z"
HOST = "host.docker.internal"


def oid(kind: int, number: int) -> str:
    return f"{kind:08x}-0000-4000-8000-{number:012x}"


def reference(target: str, kind: str) -> dict:
    return {"@ns": TYPES, "oid": target, "relation": "org:default", "type": f"c:{kind}"}


def thing(identifier: str, is_a: str, **fields) -> dict:
    return {"@ns": COMMON + "common-3", "@type": f"c:{is_a}", "oid": identifier, "version": "1", **fields}


def stored() -> dict:
    return {"@id": 1, "storage": {"createTimestamp": MADE, "modifyTimestamp": MADE}}


def assignment(number: int, role: str, by_rule: bool) -> dict:
    where = {"mappingSpecification": {"definitionObjectRef": reference(TEMPLATE, "ObjectTemplateType"), "mappingName": "roles"}} if by_rule else \
        {"acquisition": {"@id": 5, "timestamp": MADE, "actorRef": reference(ADMINISTRATOR, "UserType"), "channel": COMMON + "channels-3#user"}}
    return {"@id": number, "@metadata": {"@id": 4, "storage": {"createTimestamp": MADE}, "provenance": where},
            "targetRef": reference(role, "RoleType"), "activation": {"effectiveStatus": "enabled"}}


def had(person: str, role: str, number: int, *steps: dict) -> dict:
    first = {"@id": 9, "segmentOrder": 1, "assignmentId": number, "matchingOrder": True, "targetRef": reference(role, "RoleType")}
    return {**reference(role, "RoleType"), "@metadata": {"@id": 8, "storage": {"createTimestamp": MADE}, "provenance": {"assignmentPath": {
        "sourceRef": reference(person, "UserType"), "segment": [first, *steps] if steps else first}}}}


class Midpoint:
    def __init__(self, people: int, roles: int):
        objects, links = [], []
        self.accounts, self.groups, self.people = [], [], []
        self.roles = [thing(FOUNDER, "RoleType", name="Superuser", activation={"effectiveStatus": "enabled"}, **{"@metadata": stored()}),
                      thing(READER_ROLE, "RoleType", name="IDENTIVYR reader", activation={"effectiveStatus": "enabled"}, **{"@metadata": stored()})]
        times = {"created_at": MADE, "modified_at": MADE}

        def shadow(kind: str, intent: str, identifier: str, guid: str, to: list) -> dict:
            to.append(thing(identifier, "ShadowType", resourceRef=reference(RESOURCE, "ResourceType"), primaryIdentifierValue=guid, kind=kind,
                            intent=intent, exists=True, activation={"administrativeStatus": "enabled"}))
            objects.append(["account" if kind == "account" else "directory-group", identifier,
                            {"directory_object_guid": guid, "administrative_status": "enabled", "exists": "true"}])
            return reference(identifier, "ShadowType")

        for r in range(roles):
            link = shadow("entitlement", "group", oid(2, r), oid(3, r), self.groups)
            self.roles.append(thing(oid(1, r), "RoleType", name=f"Role {r:06d}", linkRef=link, activation={"effectiveStatus": "enabled"},
                                    **{"@metadata": stored()}))
            links.append(["projects-to", oid(1, r), oid(2, r)])
        for role in self.roles:
            objects.append(["role", role["oid"], {"name": role["name"], "effective_status": "enabled", **times}])
        for p in range(people):
            person, mine, given = oid(4, p), [oid(1, (p * 7 + k * 13) % roles) for k in range(4)], []
            for number in (1, 2, 3):
                given.append(assignment(number, mine[number - 1], number == 2))
                objects.append(["assignment", f"{person}/{number}", {"origin": "by-rule" if number == 2 else "given", "to_role": "true",
                                                                    "effective_status": "enabled", "created_at": MADE}])
                links += [["has-assignment", person, f"{person}/{number}"], ["gives", f"{person}/{number}", mine[number - 1]]]
            # The third role holds the fourth.
            within = {"@id": 10, "segmentOrder": 2, "inducementId": 1, "matchingOrder": True, "targetRef": reference(mine[3], "RoleType")}
            links += [["gives", f"{person}/3", mine[3]], *(["has-role", person, r] for r in mine), ["has-account", person, oid(5, p)]]
            link = shadow("account", "default", oid(5, p), oid(6, p), self.accounts)
            self.people.append(thing(person, "UserType", employeeNumber=f"N-{p}", activation={"administrativeStatus": "enabled", "effectiveStatus": "enabled"},
                                     linkRef=link, assignment=given, roleMembershipRef=[had(person, mine[n], n + 1) for n in range(3)]
                                     + [had(person, mine[3], 3, within)], **{"@metadata": stored()}))
            objects.append(["person", person, {"employee_number": f"N-{p}", "administrative_status": "enabled", "effective_status": "enabled", **times}])
        self.reader = thing(READER, "UserType", activation={"effectiveStatus": "enabled"}, assignment=assignment(1, READER_ROLE, False),
                            roleMembershipRef=had(READER, READER_ROLE, 1), **{"@metadata": stored()})
        self.people.append(self.reader)
        objects += [["person", READER, {"effective_status": "enabled", **times}],
                    ["assignment", f"{READER}/1", {"origin": "given", "to_role": "true", "effective_status": "enabled", "created_at": MADE}]]
        links += [["has-assignment", READER, f"{READER}/1"], ["gives", f"{READER}/1", READER_ROLE], ["has-role", READER, READER_ROLE]]
        self.dump = {"objects": objects, "relationships": [list(x) for x in sorted({tuple(x) for x in links})]}

    def answer(self, path: str, body: dict) -> tuple[list, int] | None:
        query = body["query"]
        text, paging = query.get("filter", {}).get("text", ""), query["paging"]
        one = re.fullmatch(r'\. inOid \("([0-9a-f-]{36})"\)', text)
        kind = re.fullmatch(rf'resourceRef matches \(oid = "{RESOURCE}"\) and kind = "(account|entitlement)" and intent = "(?:default|group)"', text)
        if path == "/midpoint/ws/rest/users/search?returnTotalCount=true" and not text:
            found = self.people
        elif path == "/midpoint/ws/rest/roles/search?returnTotalCount=true" and (one or not text):
            found = self.roles if not one else [r | {"authorization": authorizations()} if r["oid"] == READER_ROLE else r
                                                for r in self.roles[:2] if r["oid"] == one[1]]
        elif path == "/midpoint/ws/rest/shadows/search?returnTotalCount=true&options=noFetch" and kind:
            found = self.accounts if kind[1] == "account" else self.groups
        else:
            return None
        return found[paging["offset"]:paging["offset"] + paging["maxSize"]], len(found)


def authorizations() -> list:
    """The rights of the guide, as midPoint gives them back."""
    out = []
    for name, actions, kind, own, items in midpoint_lab.RIGHTS:
        named = [f"{SECURITY}authorization-{a}" for a in actions]
        out.append({"@id": len(out) + 2, "name": "identivyr-" + name, "action": named if len(named) > 1 else named[0]})
        if kind:
            out[-1]["object"] = {"type": f"c:{kind}"} | ({"filter": {"inOid": {"value": READER_ROLE}}} if own else {})
            out[-1]["item"] = list(items)
    return out


def certificate(folder: pathlib.Path) -> None:
    def openssl(*arguments) -> None:
        subprocess.run(["openssl", *arguments], cwd=folder, check=True, capture_output=True, timeout=60)

    new = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes"]
    openssl("req", "-x509", *new, "-keyout", "ca.key", "-out", "ca.pem", "-days", "2", "-subj", "/CN=generated midPoint authority",
            "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign")
    (folder / "extensions").write_text(f"subjectAltName=DNS:{HOST}\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n")
    openssl("req", *new, "-keyout", "server.key", "-out", "request", "-subj", f"/CN={HOST}")
    openssl("x509", "-req", "-in", "request", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial", "-days", "2", "-extfile", "extensions", "-out", "server.pem")
    (folder / "ca.key").unlink()


def main() -> None:
    address, port, folder = sys.argv[1], int(sys.argv[2]), pathlib.Path(sys.argv[3])
    midpoint = Midpoint(int(sys.argv[4]) if len(sys.argv) > 4 else 7500, int(sys.argv[5]) if len(sys.argv) > 5 else 500)
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "ready").unlink(missing_ok=True)
    certificate(folder)
    password = secrets.token_urlsafe(24)
    (folder / "password").touch(mode=0o600)
    (folder / "password").write_text(password)
    (folder / "dump.json").write_text(json.dumps(midpoint.dump))
    identity = hashlib.sha256(f"{FOUNDER}|{MADE}".encode()).hexdigest()
    (folder / "connector.properties").write_text("\n".join([
        f"server=https://{HOST}:{port}", "user=reader", f"directory-resource={RESOURCE}", f"ca-file={folder / 'ca.pem'}",
        f"password-file={folder / 'password'}", f"instance-identity={identity}", "directory-base=ou=none,dc=lab,dc=identivyr,dc=test"]) + "\n")
    expected = "Basic " + base64.b64encode(f"reader:{password}".encode()).decode()

    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def reply(self, status: int, tree: dict | None = None, total: int | None = None) -> None:
            body = b"" if tree is None else json.dumps(tree, separators=(",", ":")).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            if total is not None:
                self.send_header("X-Total-Count", str(total))
            self.end_headers()
            self.wfile.write(body)

        def ask(self) -> None:
            body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
            if not secrets.compare_digest(self.headers.get("Authorization", ""), expected):
                return self.reply(401)
            if self.command == "GET" and self.path == "/midpoint/ws/rest/self":
                return self.reply(200, {"user": {n: v for n, v in midpoint.reader.items() if n != "@type"}})
            found = midpoint.answer(self.path, json.loads(body)) if self.command == "POST" else None
            if found is None:
                return self.reply(403)
            objects, total = found
            held = {"@ns": COMMON + "api-types-3", "@type": COMMON + "api-types-3#ObjectListType"}
            if objects:
                held["object"] = objects[0] if len(objects) == 1 else objects
            return self.reply(200, {"@ns": TYPES, "object": held}, total)

        do_GET = do_POST = ask

        def log_message(self, *_) -> None:
            print("request", flush=True)

    server = http.server.ThreadingHTTPServer((address, port), Handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.load_cert_chain(folder / "server.pem", folder / "server.key")
    server.socket = context.wrap_socket(server.socket, server_side=True)
    (folder / "ready").touch()
    server.serve_forever()


if __name__ == "__main__":
    main()
