#!/usr/bin/env python3
"""The enterprise Keycloak lab's own tool: it makes and changes the synthetic realm as the lab's administrator.

  realm.py create                 the realm 'corp' with a secret of its own in every place that can hold one
  realm.py generate SEED USERS GROUPS ROLES
                                  accounts, groups, roles and assignments drawn from SEED
  realm.py federate               federate the realm with the Active Directory lab, and import its accounts
  realm.py sync                   import the accounts of that directory again
  realm.py step NAME [ARGUMENT]   one change of the scenario (see STEPS)
  realm.py dump                   the realm as the administrator reads it, as JSON
  realm.py denials                as the read-only client: what Keycloak itself refuses to it
  realm.py crossing               as the read-only client: the secrets in free fields that Keycloak's answers show to it
  realm.py churn SECONDS          rename one group again and again
  realm.py rotate                 give the read-only client the secret in the file reader-next, and end its older tokens
  realm.py accepts                what Keycloak answers to the client secret in the file reader

It runs in a container on the target's network (keycloak-lab.sh). Secrets are read from files in /run/idv/secrets and
never printed; the markers, one for each place that can hold a secret, are made by keycloak-lab.sh.
"""
import json
import os
import random
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

SERVER = "https://idv-keycloak-target:8443"
REALM = "corp"
READER = "identivyr-reader"
READER_ROLES = ["view-users", "view-realm", "view-clients", "view-identity-providers"]
SECRETS = "/run/idv/secrets"
STORAGE = "org.keycloak.storage.UserStorageProvider"
MAPPER = "org.keycloak.storage.ldap.mappers.LDAPStorageMapper"
AD_BASE = "OU=IDV-Sample-Bank,DC=lab,DC=identivyr,DC=test"


def secret(name: str) -> str:
    with open(os.path.join(SECRETS, name), encoding="utf-8") as f:
        return f.read().strip()


class Admin:
    def __init__(self) -> None:
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(
            context=ssl.create_default_context(cafile="/run/idv/ca.pem")))
        self.until = 0.0
        self.held = ""

    def send(self, method: str, path: str, body=None, form=None, token=None):
        headers = {}
        data = None
        if form is not None:
            data = urllib.parse.urlencode(form).encode()
        elif body is not None:
            data = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        if token:
            headers["Authorization"] = "Bearer " + token
        try:
            with self.opener.open(urllib.request.Request(SERVER + path, data, headers, method=method), timeout=120) as r:
                return r.status, r.read()
        except urllib.error.HTTPError as e:
            return e.code, e.read()

    def token(self) -> str:
        if time.monotonic() > self.until:
            status, body = self.send("POST", "/realms/master/protocol/openid-connect/token", form={
                "grant_type": "password", "client_id": "admin-cli", "username": "lab-administrator",
                "password": secret("administrator_password")})
            if status != 200:
                sys.exit(f"FAIL: the administrator could not sign in ({status})")
            self.held = json.loads(body)["access_token"]
            self.until = time.monotonic() + 30
        return self.held

    def call(self, method: str, path: str, body=None):
        status, answer = self.send(method, "/admin/realms" + path, body, token=self.token())
        if status not in (200, 201, 204):
            sys.exit(f"FAIL: {method} {path.split('?')[0]}: {status}")
        return json.loads(answer) if answer else None

    def get(self, path: str):
        return self.call("GET", f"/{REALM}{path}")

    def pages(self, path: str) -> list:
        out, first = [], 0
        while True:
            page = self.get(f"{path}{'&' if '?' in path else '?'}first={first}&max=500")
            if not page:
                return out
            out += page
            first += 500

    def client(self, client_id: str) -> str:
        return self.get(f"/clients?clientId={client_id}")[0]["id"]

    def user(self, name: str) -> str:
        return self.get(f"/users?username={urllib.parse.quote(name)}&exact=true")[0]["id"]

    def role(self, name: str, client: str = None) -> dict:
        q = urllib.parse.quote(name, safe="")
        return self.get(f"/clients/{self.client(client)}/roles/{q}" if client else f"/roles/{q}")

    def group(self, path: str) -> dict:
        return self.get("/group-by-path/" + urllib.parse.quote(path.lstrip("/")))

    def reader(self) -> str:
        return self.get(f"/clients/{self.client(READER)}/service-account-user")["id"]


def user(name: str, first: str, **more) -> dict:
    return {"username": name, "enabled": True, "firstName": first, "lastName": first + "-idvlastname",
            "email": f"{first.lower()}@idvmail.example", "attributes": {"notes": [secret("marker-user-attribute")]},
            "credentials": [{"type": "password", "value": secret("marker-user")}], **more}


def client(name: str, **more) -> dict:
    return {"clientId": name, "enabled": True, "protocol": "openid-connect", **more}


def realm() -> dict:
    return {
        "realm": REALM, "enabled": True,
        "smtpServer": {"host": "mail.corp.example", "from": "realm@corp.example", "auth": "true", "user": "mailer",
                       "password": secret("marker-mail")},
        "roles": {
            "realm": [{"name": "employee"}, {"name": "approver"}, {"name": "with/slash and space"},
                      {"name": "manager", "composite": True,
                       "composites": {"realm": ["employee", "approver"], "client": {"payroll": ["reader"]}}}],
            "client": {"payroll": [{"name": "reader"}, {"name": "writer"},
                                   {"name": "auditor", "composite": True, "composites": {"client": {"payroll": ["reader"]}}}]}},
        "clients": [
            client("payroll", secret=secret("marker-client"), serviceAccountsEnabled=True, fullScopeAllowed=False,
                   redirectUris=["https://payroll.corp.example/*"],
                   attributes={"notes": secret("marker-client-attribute"), "client.secret.rotated": secret("marker-client-rotated")}),
            client("nightly-report", secret=secret("marker-client-two"), serviceAccountsEnabled=True, standardFlowEnabled=False),
            client("intranet", publicClient=True, redirectUris=["https://intranet.corp.example/*"]),
            client("disabled-app", publicClient=True) | {"enabled": False},
            client("https://wiki.corp.example/saml",
                   attributes={"saml.signing.private.key": secret("marker-client-key"), "saml.client.signature": "true"})
            | {"protocol": "saml"},
            client(READER, secret=secret("reader"), serviceAccountsEnabled=True, standardFlowEnabled=False, fullScopeAllowed=True)],
        "groups": [
            {"name": "engineering", "attributes": {"notes": [secret("marker-group-attribute")]}, "realmRoles": ["employee"],
             "subGroups": [{"name": "platform", "clientRoles": {"payroll": ["writer"]}, "subGroups": [{"name": "on-call"}]}]},
            {"name": "finance", "realmRoles": ["manager"]}, {"name": "empty"}],
        "users": [
            user("anna", "Annamaria", groups=["/engineering/platform"], realmRoles=["approver"]),
            user("bruno", "Brunoldo", groups=["/finance"], clientRoles={"payroll": ["auditor"]}),
            user("carla.verdi@corp.example", "Carlottina", realmRoles=["with/slash and space"]),
            user("dario", "Dariolino", groups=["/engineering", "/finance"]) | {"enabled": False},
            # A person's account whose name looks like a service account: the name is not a proof.
            user("service-account-lookalike", "Lucilla"),
            {"username": "service-account-payroll", "enabled": True, "serviceAccountClientId": "payroll", "realmRoles": ["employee"]},
            {"username": "service-account-" + READER, "enabled": True, "serviceAccountClientId": READER,
             "clientRoles": {"realm-management": READER_ROLES}}],
        "identityProviders": [
            {"alias": "partner", "providerId": "oidc", "enabled": True, "trustEmail": True,
             "config": {"clientId": "corp", "clientSecret": secret("marker-provider"), "issuer": "https://login.partner.example",
                        "authorizationUrl": "https://login.partner.example/authorize",
                        "tokenUrl": "https://login.partner.example/token", "validateSignature": "false",
                        # A field that no type of provider declares: Keycloak keeps it, and does not mask it.
                        "notes": secret("marker-provider-free")}},
            {"alias": "supplier", "providerId": "saml", "enabled": False,
             "config": {"idpEntityId": "https://sso.supplier.example/metadata",
                        "singleSignOnServiceUrl": "https://sso.supplier.example/sso", "validateSignature": "true"}},
            {"alias": "github", "providerId": "github", "enabled": True, "linkOnly": True,
             "config": {"clientId": "corp", "clientSecret": secret("marker-provider-two")}}],
    }


def scope(a: Admin, on: str) -> None:
    """Since Keycloak 26.8.2 the administrative API asks for this client scope, and gives it to no client by itself."""
    of = next(s["id"] for s in a.get("/client-scopes") if s["name"] == "kc-admin-api")
    a.call("PUT" if on == "on" else "DELETE", f"/{REALM}/clients/{a.client(READER)}/default-client-scopes/{of}")


def create(a: Admin) -> None:
    if a.send("GET", f"/admin/realms/{REALM}", token=a.token())[0] == 200:
        a.call("DELETE", f"/{REALM}")
    a.call("POST", "", realm())
    scope(a, "on")
    a.call("POST", f"/{REALM}/users/{a.user('anna')}/federated-identity/partner",
           {"userId": "idvexternal-77", "userName": "anna@idvpartner.example"})


def generate(a: Admin, seed: str, users: str, groups: str, roles: str) -> None:
    r = random.Random(int(seed))
    names = [f"gen-role-{i:04d}" for i in range(int(roles))]
    for n in names:
        a.call("POST", f"/{REALM}/roles", {"name": n})
    paths = []
    for i in range(int(groups)):
        a.call("POST", f"/{REALM}/groups", {"name": f"gen-group-{i:04d}"})
        g = a.group(f"gen-group-{i:04d}")
        paths.append(g["path"])
        a.call("POST", f"/{REALM}/groups/{g['id']}/role-mappings/realm", [a.role(r.choice(names))])
    made, total = 0, int(users)
    while made < total:
        upto = min(made + 500, total)
        a.call("POST", f"/{REALM}/partialImport", {"ifResourceExists": "FAIL", "users": [
            {"username": f"gen-user-{i:06d}", "enabled": r.random() > 0.1, "lastName": "idvlastname",
             "groups": r.sample(paths, min(2, len(paths))), "realmRoles": [r.choice(names)]} for i in range(made, upto)]})
        made = upto


def federate(a: Admin) -> None:
    a.call("POST", f"/{REALM}/components", {
        "name": "corporate-directory", "providerId": "ldap", "providerType": STORAGE, "parentId": a.get("")["id"],
        "config": {k: [v] for k, v in {
            "enabled": "true", "vendor": "ad", "connectionUrl": "ldaps://dc1.lab.identivyr.test:636",
            "bindDn": "svc-idv-discovery@lab.identivyr.test", "bindCredential": secret("directory"), "usersDn": AD_BASE,
            "authType": "simple", "editMode": "READ_ONLY", "usernameLDAPAttribute": "sAMAccountName", "rdnLDAPAttribute": "cn",
            "uuidLDAPAttribute": "objectGUID", "userObjectClasses": "person, organizationalPerson, user", "searchScope": "2",
            "importEnabled": "true", "pagination": "true", "syncRegistrations": "false", "useTruststoreSpi": "always",
            "trustEmail": "false",
            # A field declared as plain text, where somebody could still write a secret; the condition is true of every account.
            "customUserSearchFilter": f"(|(objectClass=user)(description={secret('marker-directory-free')}))"}.items()}})
    sync(a)


def federation(a: Admin) -> dict:
    return a.get(f"/components?type={STORAGE}")[0]


def sync(a: Admin) -> None:
    print(json.dumps(a.call("POST", f"/{REALM}/user-storage/{federation(a)['id']}/sync?action=triggerFullSync")))


def change_federation(a: Admin, **config) -> None:
    f = federation(a)
    f["config"].update({k: [v] for k, v in config.items()})
    a.call("PUT", f"/{REALM}/components/{f['id']}", f)


def group_mapper(a: Admin, mode: str) -> None:
    f = federation(a)["id"]
    for m in a.get(f"/components?parent={f}"):
        if m["name"] == "lab-groups":
            a.call("DELETE", f"/{REALM}/components/{m['id']}")
    if mode == "none":
        return
    a.call("POST", f"/{REALM}/components", {
        "name": "lab-groups", "providerId": "group-ldap-mapper", "providerType": MAPPER, "parentId": f,
        "config": {k: [v] for k, v in {
            "groups.dn": AD_BASE, "group.name.ldap.attribute": "cn", "group.object.classes": "group",
            "preserve.group.inheritance": "false", "membership.ldap.attribute": "member", "membership.attribute.type": "DN",
            "membership.user.ldap.attribute": "sAMAccountName", "mode": mode,
            "user.roles.retrieve.strategy": "LOAD_GROUPS_BY_MEMBER_ATTRIBUTE", "drop.non.existing.groups.during.sync": "false",
            "groups.path": "/"}.items()}})
    m = next(m["id"] for m in a.get(f"/components?parent={f}") if m["name"] == "lab-groups")
    a.call("POST", f"/{REALM}/user-storage/{f}/mappers/{m}/sync?direction=fedToKeycloak")


def reader_role(a: Admin, client_id: str, name: str, method: str) -> None:
    where = f"clients/{a.client(client_id)}" if client_id else "realm"
    a.call(method, f"/{REALM}/users/{a.reader()}/role-mappings/{where}", [a.role(name, client_id)])


def fine_grained(a: Admin, on: str) -> None:
    r = a.get("")
    r["adminPermissionsEnabled"] = on == "on"
    a.call("PUT", f"/{REALM}", r)


def fine_grained_first(a: Admin, client_id: str) -> None:
    """Version 1 (a feature of the server): a policy lets the reader manage one client, without any role."""
    permissions = f"/clients/{a.client(client_id)}/management/permissions"
    a.call("PUT", f"/{REALM}{permissions}", {"enabled": True})
    base = f"/{REALM}/clients/{a.client('realm-management')}/authz/resource-server"
    policy = a.call("POST", base + "/policy/client", {"name": "lab-reader", "clients": [a.client(READER)], "logic": "POSITIVE"})
    manage = f"{base}/permission/scope/{a.get(permissions)['scopePermissions']['manage']}"
    p = a.call("GET", manage)
    p["policies"] = [policy["id"]]
    a.call("PUT", manage, p)


def refresh_token(a: Admin, on: str) -> None:
    c = a.get(f"/clients/{a.client(READER)}")
    c["attributes"]["client_credentials.use_refresh_token"] = on
    a.call("PUT", f"/{REALM}/clients/{c['id']}", c)


def clear_caches(a: Admin, _) -> None:
    a.call("POST", f"/{REALM}/clear-user-cache")
    a.call("POST", f"/{REALM}/clear-realm-cache")


STEPS = {
    "grant": lambda a, n: reader_role(a, "realm-management", n, "POST"),
    "revoke": lambda a, n: reader_role(a, "realm-management", n, "DELETE"),
    "grant-payroll": lambda a, n: reader_role(a, "payroll", n, "POST"),
    "revoke-payroll": lambda a, n: reader_role(a, "payroll", n, "DELETE"),
    "join": lambda a, p: a.call("PUT", f"/{REALM}/users/{a.reader()}/groups/{a.group(p)['id']}"),
    "leave": lambda a, p: a.call("DELETE", f"/{REALM}/users/{a.reader()}/groups/{a.group(p)['id']}"),
    "scope": scope,
    "fine-grained": fine_grained,
    "fine-grained-first": fine_grained_first,
    "delete-user": lambda a, n: a.call("DELETE", f"/{REALM}/users/{a.user(n)}"),
    # Whether Keycloak deletes its copy of an account that its directory no longer has.
    "delete-missing": lambda a, on: change_federation(a, removeInvalidUsersEnabled={"on": "true", "off": "false"}[on]),
    "refresh-token": lambda a, on: refresh_token(a, {"on": "true", "off": "false"}[on]),
    "import": lambda a, m: change_federation(a, importEnabled={"on": "true", "off": "false"}[m]),
    "group-mapper": group_mapper,
    "unfederate": lambda a, _: a.call("DELETE", f"/{REALM}/components/{federation(a)['id']}"),
    "clear-caches": clear_caches,
}


def churn(a: Admin, seconds: str) -> None:
    g = a.group("empty")["id"]
    end, n = time.monotonic() + float(seconds), 0
    while time.monotonic() < end:
        n += 1
        a.call("PUT", f"/{REALM}/groups/{g}", {"id": g, "name": f"empty-{n}"})
    a.call("PUT", f"/{REALM}/groups/{g}", {"id": g, "name": "empty"})
    print(n)


def reader_sign_in(a: Admin, name: str = "reader"):
    return a.send("POST", f"/realms/{REALM}/protocol/openid-connect/token",
                  form={"grant_type": "client_credentials", "client_id": READER, "client_secret": secret(name)})


def reader_token(a: Admin) -> str:
    status, body = reader_sign_in(a)
    if status != 200:
        sys.exit(f"FAIL: the reader could not sign in ({status})")
    return json.loads(body)["access_token"]


def accepts(a: Admin) -> str:
    status, body = reader_sign_in(a)
    if status == 200:
        return "accepted"
    return "refused" if status == 401 and json.loads(body).get("error") in ("invalid_client", "unauthorized_client") else str(status)


def rotate(a: Admin) -> None:
    """A new secret alone leaves the tokens already issued valid until they expire: "not before" ends them too."""
    path = f"/admin/realms/{REALM}"
    status, body = reader_sign_in(a)
    # None if a rotation was interrupted after Keycloak had changed the secret.
    held = json.loads(body)["access_token"] if status == 200 else None
    if held and a.send("GET", path, token=held)[0] != 200:
        sys.exit("FAIL: the token in use is not accepted before the rotation")
    c = a.get(f"/clients/{a.client(READER)}")
    a.call("PUT", f"/{REALM}/clients/{c['id']}", c | {"secret": secret("reader-next")})
    # Only now, and at the next whole second, which is the unit of these times: with the time read before the change, a
    # token that the old secret obtained in that same second would go on working.
    until = int(time.time()) + 1
    a.call("PUT", f"/{REALM}/clients/{c['id']}", c | {"secret": secret("reader-next"), "notBefore": until})
    time.sleep(max(0.0, until - time.time()) + 0.1)
    if held:
        answer = a.send("GET", path, token=held)[0]
        if answer != 401:
            sys.exit(f"FAIL: a token issued before the rotation is not refused after it ({answer})")
        print("ok   a token issued with the old secret worked before the change and is refused after it (401)")


def crossing(a: Admin) -> None:
    """The proof that searching for these secrets afterwards proves something: they do pass through the connector."""
    token, wrong = reader_token(a), 0
    for marker, path in {"client-attribute": "/clients", "provider-free": "/identity-provider/instances/partner",
                         "directory-free": f"/components?type={STORAGE}"}.items():
        status, body = a.send("GET", f"/admin/realms/{REALM}{path}", token=token)
        shown = status == 200 and secret("marker-" + marker).encode() in body
        wrong += not shown
        print(f"{'ok  ' if shown else 'FAIL'} the secret '{marker}' {'is' if shown else 'is not'} in Keycloak's answer to the reader")
    if wrong:
        sys.exit(1)


def denials(a: Admin) -> None:
    token = reader_token(a)
    anna, payroll, base = a.user("anna"), a.client("payroll"), f"/admin/realms/{REALM}"
    employee = a.role("employee")
    tries = {
        "create a user": ("POST", "/users", {"username": "idv-denied"}),
        "change a user": ("PUT", f"/users/{anna}", {"enabled": False}),
        "delete a user": ("DELETE", f"/users/{anna}", None),
        "reset a password": ("PUT", f"/users/{anna}/reset-password", {"type": "password", "value": "idv-denied-1"}),
        "give a role": ("POST", f"/users/{anna}/role-mappings/realm", [employee]),
        "create a group": ("POST", "/groups", {"name": "idv-denied"}),
        "create a role": ("POST", "/roles", {"name": "idv-denied"}),
        "create a client": ("POST", "/clients", {"clientId": "idv-denied"}),
        "change a client": ("PUT", f"/clients/{payroll}", {"clientId": "payroll", "enabled": False}),
        "read a client's secret": ("GET", f"/clients/{payroll}/client-secret", None),
        "regenerate a client's secret": ("POST", f"/clients/{payroll}/client-secret", None),
        "add an identity provider": ("POST", "/identity-provider/instances", {"alias": "idv-denied", "providerId": "oidc"}),
        "change the realm": ("PUT", "", {"realm": REALM, "enabled": False}),
        "export the realm": ("POST", "/partial-export?exportClients=true", None),
    }
    wrong = 0
    for what, (method, path, sent) in tries.items():
        answer, _ = a.send(method, base + path, sent, token=token)
        wrong += answer != 403
        print(f"{'ok  ' if answer == 403 else 'FAIL'} {answer} {what}")
    if wrong:
        sys.exit(1)


def composites(a: Admin, role: dict, edges: list) -> None:
    if role["composite"]:
        for r in a.get(f"/roles-by-id/{role['id']}/composites"):
            edges.append(["includes-client-role" if r["clientRole"] else "includes-realm-role", role["id"], r["id"]])


def mappings(a: Admin, owner: str, owner_id: str, edges: list) -> None:
    m = a.get(owner + "/role-mappings")
    for r in m.get("realmMappings", []):
        edges.append(["has-realm-role", owner_id, r["id"]])
    for c in m.get("clientMappings", {}).values():
        for r in c["mappings"]:
            edges.append(["has-client-role", owner_id, r["id"]])


def said(value: bool) -> str:
    return str(value).lower()


def dump(a: Admin) -> dict:
    """What discovery should find, asked in other ways than discovery asks: the assignments by account, not by role."""
    objects, edges, providers = [], [], {}
    realm_id = a.get("")["id"]
    objects.append(["realm", realm_id, REALM, ""])
    for c in a.pages("/clients"):
        objects.append(["client", c["id"], c["clientId"], said(c["enabled"])])
        for r in a.pages(f"/clients/{c['id']}/roles"):
            objects.append(["client-role", r["id"], r["name"], ""])
            edges.append(["role-of-client", r["id"], c["id"]])
            composites(a, r, edges)
    for r in a.pages("/roles"):
        objects.append(["realm-role", r["id"], r["name"], ""])
        composites(a, r, edges)
    for p in a.get("/identity-provider/instances"):
        providers[p["alias"]] = p["internalId"]
        objects.append(["identity-provider", p["internalId"], p["alias"], said(p["enabled"])])
        edges.append(["trusts-identity-provider", realm_id, p["internalId"]])
    for f in a.get(f"/components?type={STORAGE}"):
        objects.append(["user-federation", f["id"], f["name"], ""])
        edges.append(["trusts-directory", realm_id, f["id"]])
    for u in a.pages("/users?createdAfter=0&briefRepresentation=true"):
        guid = u.get("attributes", {}).get("LDAP_ID", [""])[0]
        objects.append(["user", u["id"], u["username"], said(u["enabled"]) + (" " + guid if guid else "")])
        if u.get("federationLink"):
            edges.append(["from-directory", u["id"], u["federationLink"]])
        for g in a.pages(f"/users/{u['id']}/groups"):
            edges.append(["member-of", u["id"], g["id"]])
        for i in a.get(f"/users/{u['id']}/federated-identity"):
            edges.append(["linked-to-identity-provider", u["id"], providers[i["identityProvider"]]])
        mappings(a, f"/users/{u['id']}", u["id"], edges)
    todo = [(g, None) for g in a.pages("/groups")]
    while todo:
        g, parent = todo.pop()
        objects.append(["group", g["id"], g["name"], ""])
        if parent:
            edges.append(["subgroup-of", g["id"], parent])
        mappings(a, f"/groups/{g['id']}", g["id"], edges)
        todo += [(s, g["id"]) for s in a.pages(f"/groups/{g['id']}/children")]
    return {"objects": sorted(objects), "relationships": sorted(edges)}


def main() -> None:
    a = Admin()
    match sys.argv[1:]:
        case ["create"]:
            create(a)
        case ["generate", seed, users, groups, roles]:
            generate(a, seed, users, groups, roles)
        case ["federate"]:
            federate(a)
        case ["sync"]:
            sync(a)
        case ["step", name, *rest] if name in STEPS and len(rest) < 2:
            STEPS[name](a, rest[0] if rest else None)
        case ["dump"]:
            json.dump(dump(a), sys.stdout)
        case ["denials"]:
            denials(a)
        case ["crossing"]:
            crossing(a)
        case ["rotate"]:
            rotate(a)
        case ["accepts"]:
            print(accepts(a))
        case ["churn", seconds]:
            churn(a, seconds)
        case _:
            sys.exit(__doc__)


if __name__ == "__main__":
    main()
