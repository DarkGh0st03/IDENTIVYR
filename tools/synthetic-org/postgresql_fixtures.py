"""PostgreSQL fixtures of the synthetic organization (M1.3; ADR-040).

``export_postgresql`` turns a validated dataset into two files in two different directories:

  * ``fixtures.sql``: a psql script for the lab's PostgreSQL target, run by the lab's provisioning
    identity (the superuser, through the Unix socket inside the container). The connector never reads it.
  * ``evaluation.json``: what discovery is expected to find, for comparison after a run. It is
    evaluation ground truth: it is never given to the connector or the read plane.

Derived from ``organization.json`` only (never ``ground-truth.json``): the ``finance-db`` source system's
accounts (users and database-user NHIs) become login roles, its tables become tables of the schema
``payments`` of the database ``finance``, and its grants become table privileges (read: SELECT; write:
INSERT, UPDATE, DELETE; use: REFERENCES, TRIGGER); grants to accounts of other source systems cannot
exist in a database and are only counted. The grants to directory groups become grants to
NOLOGIN group roles of the same names; which login roles are members of them is synthetic (the dataset's
memberships are directory memberships, and M1.3 correlates nothing). The ``schema.payments`` application
permission becomes USAGE (read, use) or USAGE and CREATE (write) on that schema.

On top of the dataset, a fixed set of catalog cases the connector must report exactly: nested group
roles with ADMIN, INHERIT and SET options and a non-default grantor; SUPERUSER, BYPASSRLS and
NOLOGIN roles; column privileges; a PUBLIC grant (residual exposure); a table with an empty ACL and
one with a NULL ACL; a view, a sequence and a materialized view; row-level security policies;
default privileges; a second database (``analytics``), and objects outside the boundary: an uncovered
schema (``restricted``) and an uncovered database (``outside_db``) on which the discovery identity has
no CONNECT privilege.

Canary values (synthetic markers, not credentials) are placed in a table row, a function body and a
policy expression: discovery must never read data, code or expressions, and the lab checks that none
of them appears in the platform database or the logs.
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

import synthetic_org as so

FIXTURES_FILE = "fixtures.sql"
EVALUATION_FILE = "evaluation.json"
EVALUATION_SCHEMA = "identivyr.postgresql-evaluation/v1"
SOURCE_KEY = "finance-db"
DATABASES = ["analytics", "finance"]
OUTSIDE_DATABASE = "outside_db"
COVERED_SCHEMAS = ["analytics.reports", "finance.ledger", "finance.payments"]
UNCOVERED_SCHEMAS = ["finance.restricted"]
DISCOVERY_ROLE = "idv_discovery"
OWNER = "idv_finance_owner"
ANALYTICS_OWNER = "idv_analytics_owner"
PERMISSION_PRIVILEGES = {"read": ["SELECT"], "write": ["DELETE", "INSERT", "UPDATE"], "use": ["REFERENCES", "TRIGGER"]}
SCHEMA_PRIVILEGES = {"read": ["USAGE"], "use": ["USAGE"], "write": ["CREATE", "USAGE"]}
ALL_TABLE = ["DELETE", "INSERT", "MAINTAIN", "REFERENCES", "SELECT", "TRIGGER", "TRUNCATE", "UPDATE"]
ROLE_NAME = re.compile(r"^[a-z][a-z0-9_-]{0,62}$")


def quote(identifier: str) -> str:
    """A PostgreSQL identifier, always quoted (dataset names contain hyphens)."""
    if not ROLE_NAME.match(identifier):
        raise so.ConfigurationError(f"identifier {identifier!r} is not a simple lower-case name")
    return '"' + identifier + '"'


def literal(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


def _ordinal(name: str) -> int:
    digits = re.findall(r"\d+", name)
    return int(digits[-1]) if digits else 0


def postgresql_fixtures(organization: dict) -> tuple[str, dict]:
    """The fixture script and the evaluation manifest."""
    system = next(s["id"] for s in organization["source_systems"] if s["key"] == SOURCE_KEY)
    accounts = sorted((a for a in organization["accounts"] if a["source_system_id"] == system),
                      key=lambda a: a["login"])
    if not accounts:
        raise so.ConfigurationError(f"the dataset has no {SOURCE_KEY} accounts")
    account_by_id = {a["id"]: a for a in accounts}
    resources = {r["id"]: r for r in organization["resources"] if r["source_system_id"] == system}
    tables = sorted((r for r in resources.values() if r["resource_type"] == "table"), key=lambda r: (_ordinal(r["name"]), r["name"]))
    schema_permission = next((r for r in resources.values() if r["resource_type"] == "application-permission"), None)
    groups = {g["id"]: g for g in organization["groups"]}
    nhi_accounts = {n["account_id"] for n in organization["non_human_identities"]}

    marker = hashlib.sha256(json.dumps(organization["metadata"], sort_keys=True).encode()).hexdigest()[:16]
    canaries = {"row": f"idv-pg-canary-row-{marker}", "function": f"idv-pg-canary-function-{marker}",
                "policy": f"idv-pg-canary-policy-{marker}"}

    # Roles ---------------------------------------------------------------------------------------
    roles: dict[str, dict] = {}

    def role(name: str, login: bool, superuser=False, bypass_rls=False, inherit=True, create_role=False, valid_until=None):
        roles[name] = {"name": name, "can_login": login, "superuser": superuser, "bypass_rls": bypass_rls,
                       "inherit": inherit, "create_role": create_role, "valid_until": valid_until}

    for a in accounts:
        role(a["login"], a["enabled"])
    granted_groups = sorted({groups[g["subject_id"]]["name"] for g in organization["grants"]
                             if g["resource_id"] in resources and g["subject_type"] == "group"})
    for name in granted_groups:
        role(name, False)
    role(OWNER, False)
    role(ANALYTICS_OWNER, False)
    role("idv_readers", False)
    role("idv_writers", False)
    role("idv_auditors", False)
    role("idv_dba", True, create_role=True)
    role("idv_breakglass", False, superuser=True)
    role("idv_rls_exempt", True, bypass_rls=True)
    role("idv_noinherit", True, inherit=False, valid_until="2030-01-01T00:00:00Z")
    role("idv_outside_admin", True)

    # Memberships: (member, role, admin, inherit, set, grantor)
    memberships: list[dict] = []

    def member(m: str, r: str, admin=False, inherit=True, set_=True, grantor="postgres"):
        memberships.append({"member": m, "role": r, "admin_option": admin, "inherit_option": inherit,
                            "set_option": set_, "grantor": grantor})

    users = [a["login"] for a in accounts if a["id"] not in nhi_accounts]
    services = [a["login"] for a in accounts if a["id"] in nhi_accounts]
    for i, g in enumerate(granted_groups):
        for login in users[i % 7::max(1, len(granted_groups) // 2)][:3]:
            member(login, g)
    member("idv_writers", "idv_readers", admin=True)          # nested: writers hold the readers' privileges
    member("idv_writers", OWNER, inherit=False, set_=True)    # may SET ROLE to the owner, does not inherit
    member("idv_auditors", "idv_readers", admin=True)
    member("idv_dba", "idv_auditors", admin=True)
    if users:
        member(users[0], "idv_readers", grantor="idv_auditors")  # granted by a role holding ADMIN OPTION
        member(users[-1], "idv_writers", inherit=False, set_=False)
    if services:
        member(services[0], "idv_writers")
    if granted_groups:
        member(granted_groups[0], "idv_readers")              # a directory group nested in a database role
    member("idv_noinherit", "idv_readers")

    # Objects and privileges ----------------------------------------------------------------------
    relations: list[dict] = []
    acl: list[dict] = []   # explicit entries: object, grantee ("PUBLIC" for public), grantor, privileges, grantable

    def relation(db, schema, name, kind, owner, acl_state):
        relations.append({"database": db, "schema": schema, "name": name, "kind": kind, "owner": owner, "acl_state": acl_state})

    def entry(kind, db, schema, name, grantee, grantor, privileges, grantable=(), column=None):
        acl.append({"object_kind": kind, "database": db, "schema": schema, "name": name, "column": column,
                    "grantee": grantee, "grantor": grantor, "privileges": sorted(privileges), "grantable": sorted(grantable)})

    table_grants: dict[tuple[str, str], set[str]] = {}
    schema_grants: dict[str, set[str]] = {}
    not_representable = 0
    for g in sorted(organization["grants"], key=lambda g: g["id"]):
        resource = resources.get(g["resource_id"])
        if resource is None:
            continue
        if g["subject_type"] == "group":
            grantee = groups[g["subject_id"]]["name"]
        elif g["subject_id"] in account_by_id:
            grantee = account_by_id[g["subject_id"]]["login"]
        else:
            # An account of another system: only roles of this cluster can hold its privileges.
            not_representable += 1
            continue
        if resource["resource_type"] == "table":
            table_grants.setdefault((resource["name"], grantee), set()).update(PERMISSION_PRIVILEGES[g["permission"]])
        else:
            schema_grants.setdefault(grantee, set()).update(SCHEMA_PRIVILEGES[g["permission"]])

    sql: list[str] = [
        "-- IDENTIVYR M1.3 PostgreSQL lab fixtures (synthetic). Generated by tools/synthetic-org; do not edit.",
        "\\set ON_ERROR_STOP 1",
        "SET client_min_messages = warning;",
    ]
    for r in roles.values():
        options = ["LOGIN" if r["can_login"] else "NOLOGIN", "SUPERUSER" if r["superuser"] else "NOSUPERUSER",
                   "BYPASSRLS" if r["bypass_rls"] else "NOBYPASSRLS", "INHERIT" if r["inherit"] else "NOINHERIT",
                   "CREATEROLE" if r["create_role"] else "NOCREATEROLE"]
        if r["valid_until"]:
            options.append("VALID UNTIL " + literal(r["valid_until"].replace("T", " ").replace("Z", "+00")))
        sql.append(f"CREATE ROLE {quote(r['name'])} {' '.join(options)};")
    # Grants from postgres first, then those made by another grantor (which must hold ADMIN OPTION).
    for m in sorted(memberships, key=lambda m: m["grantor"] != "postgres"):
        opts = [f"ADMIN {str(m['admin_option']).upper()}", f"INHERIT {str(m['inherit_option']).upper()}",
                f"SET {str(m['set_option']).upper()}"]
        by = "" if m["grantor"] == "postgres" else f" GRANTED BY {quote(m['grantor'])}"
        sql.append(f"GRANT {quote(m['role'])} TO {quote(m['member'])} WITH {', '.join(opts)}{by};")

    for db, owner in (("finance", OWNER), ("analytics", ANALYTICS_OWNER), (OUTSIDE_DATABASE, "idv_outside_admin")):
        sql.append(f"CREATE DATABASE {db} OWNER {quote(owner)};")
        sql.append(f"REVOKE CONNECT, TEMPORARY ON DATABASE {db} FROM PUBLIC;")
    sql.append(f"GRANT CONNECT ON DATABASE finance TO {quote('idv_readers')}, {quote('idv_writers')};")
    sql.append(f"GRANT CONNECT, TEMPORARY ON DATABASE analytics TO {quote('idv_auditors')} WITH GRANT OPTION;")
    databases_eval = [
        {"name": "finance", "owner": OWNER, "acl": [
            {"grantee": "idv_readers", "grantor": "postgres", "privileges": ["CONNECT"], "grantable": []},
            {"grantee": "idv_writers", "grantor": "postgres", "privileges": ["CONNECT"], "grantable": []},
            {"grantee": OWNER, "grantor": OWNER, "privileges": ["CONNECT", "CREATE", "TEMPORARY"], "grantable": []}]},
        {"name": "analytics", "owner": ANALYTICS_OWNER, "acl": [
            {"grantee": "idv_auditors", "grantor": "postgres", "privileges": ["CONNECT", "TEMPORARY"], "grantable": ["CONNECT", "TEMPORARY"]},
            {"grantee": ANALYTICS_OWNER, "grantor": ANALYTICS_OWNER, "privileges": ["CONNECT", "CREATE", "TEMPORARY"], "grantable": []}]},
    ]
    # The lab's identity step (postgresql-lab.sh identity) grants the discovery role CONNECT on each
    # covered database; it is part of what discovery must find.
    for d in databases_eval:
        d["acl"].append({"grantee": DISCOVERY_ROLE, "grantor": "postgres", "privileges": ["CONNECT"], "grantable": []})
    # Grants by a superuser are recorded with the object owner as grantor.
    for d in databases_eval:
        for e in d["acl"]:
            if e["grantor"] == "postgres":
                e["grantor"] = d["owner"]

    # finance: payments (dataset tables), ledger (catalog cases), restricted (not covered).
    sql += ["\\connect finance", "SET client_min_messages = warning;",
            f"CREATE SCHEMA payments AUTHORIZATION {quote(OWNER)};",
            f"CREATE SCHEMA ledger AUTHORIZATION {quote(OWNER)};",
            f"CREATE SCHEMA restricted AUTHORIZATION {quote(OWNER)};",
            "REVOKE CREATE ON SCHEMA public FROM PUBLIC;",
            f"SET ROLE {quote(OWNER)};"]
    schemas_eval = [{"database": "finance", "name": n, "owner": OWNER} for n in ("ledger", "payments", "restricted")]
    for t in tables:
        sql.append(f"CREATE TABLE payments.{quote(t['name'])} (id bigint PRIMARY KEY, amount numeric(12, 2), note text);")
    for (table, grantee), privileges in sorted(table_grants.items()):
        sql.append(f"GRANT {', '.join(sorted(privileges))} ON payments.{quote(table)} TO {quote(grantee)};")
        entry("relation", "finance", "payments", table, grantee, OWNER, privileges)
    granted_tables = {t for (t, _) in table_grants}
    for t in tables:
        state = "explicit" if t["name"] in granted_tables else "default"
        relation("finance", "payments", t["name"], "table", OWNER, state)
        if state == "explicit":
            entry("relation", "finance", "payments", t["name"], OWNER, OWNER, ALL_TABLE)
    for grantee, privileges in sorted(schema_grants.items()):
        sql.append(f"GRANT {', '.join(sorted(privileges))} ON SCHEMA payments TO {quote(grantee)};")
        entry("schema", "finance", None, "payments", grantee, OWNER, privileges)
    if schema_grants:
        entry("schema", "finance", None, "payments", OWNER, OWNER, ["CREATE", "USAGE"])

    sql += [
        "CREATE TABLE ledger.entries (id bigint PRIMARY KEY, account text, amount numeric(12, 2), note text);",
        f"INSERT INTO ledger.entries VALUES (1, 'synthetic', 10.00, {literal(canaries['row'])});",
        "CREATE TABLE ledger.vault (id bigint);",
        "REVOKE ALL ON ledger.vault FROM " + quote(OWNER) + ";",
        "CREATE TABLE ledger.untouched (id bigint);",
        "CREATE VIEW ledger.v_balances AS SELECT account, sum(amount) AS total FROM ledger.entries GROUP BY account;",
        "CREATE MATERIALIZED VIEW ledger.mv_daily AS SELECT 1 AS day WITH NO DATA;",
        "CREATE SEQUENCE ledger.entry_seq;",
        "CREATE TABLE ledger.events (id bigint, at date) PARTITION BY RANGE (at);",
        "CREATE TABLE ledger.events_2026 PARTITION OF ledger.events FOR VALUES FROM ('2026-01-01') TO ('2027-01-01');",
        f"GRANT USAGE ON SCHEMA ledger TO {quote('idv_readers')};",
        f"GRANT SELECT ON ledger.entries TO {quote('idv_readers')} WITH GRANT OPTION;",
        f"GRANT INSERT, UPDATE ON ledger.entries TO {quote('idv_writers')};",
        f"GRANT SELECT (id, amount), UPDATE (note) ON ledger.entries TO {quote('idv_auditors')};",
        "GRANT SELECT ON ledger.v_balances TO PUBLIC;",
        f"GRANT USAGE ON SEQUENCE ledger.entry_seq TO {quote('idv_writers')};",
        "ALTER TABLE ledger.entries ENABLE ROW LEVEL SECURITY;",
        f"CREATE POLICY p_readers ON ledger.entries FOR SELECT TO {quote('idv_readers')} USING (note <> {literal(canaries['policy'])});",
        f"CREATE POLICY p_writers ON ledger.entries AS RESTRICTIVE FOR UPDATE TO {quote('idv_writers')}, {quote('idv_auditors')}"
        " USING (true) WITH CHECK (amount >= 0);",
        "CREATE POLICY p_public ON ledger.entries FOR INSERT WITH CHECK (amount < 1000000);",
        f"ALTER DEFAULT PRIVILEGES IN SCHEMA ledger GRANT SELECT ON TABLES TO {quote('idv_auditors')};",
        "ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;",
        f"CREATE FUNCTION ledger.marker() RETURNS text LANGUAGE sql AS $$ SELECT {literal(canaries['function'])} $$;",
        "CREATE TABLE restricted.salaries (employee text, amount numeric(12, 2));",
        f"INSERT INTO restricted.salaries VALUES ({literal(canaries['row'])}, 1);",
        f"GRANT SELECT ON restricted.salaries TO {quote('idv_auditors')};",
        "RESET ROLE;",
        # A grant made by a role holding the grant option, not by the owner.
        f"SET ROLE {quote('idv_readers')};",
        f"GRANT SELECT ON ledger.entries TO {quote('idv_noinherit')};",
        "RESET ROLE;",
    ]
    for name, kind, state in (("entries", "table", "explicit"), ("vault", "table", "empty"), ("untouched", "table", "default"),
                              ("v_balances", "view", "explicit"), ("mv_daily", "materialized-view", "default"),
                              ("entry_seq", "sequence", "explicit"), ("events", "partitioned-table", "default"),
                              ("events_2026", "table", "default")):
        relation("finance", "ledger", name, kind, OWNER, state)
    entry("schema", "finance", None, "ledger", "idv_readers", OWNER, ["USAGE"])
    entry("schema", "finance", None, "ledger", OWNER, OWNER, ["CREATE", "USAGE"])
    entry("relation", "finance", "ledger", "entries", "idv_readers", OWNER, ["SELECT"], grantable=["SELECT"])
    entry("relation", "finance", "ledger", "entries", "idv_writers", OWNER, ["INSERT", "UPDATE"])
    entry("relation", "finance", "ledger", "entries", "idv_noinherit", "idv_readers", ["SELECT"])
    entry("relation", "finance", "ledger", "entries", OWNER, OWNER, ALL_TABLE)
    entry("column", "finance", "ledger", "entries", "idv_auditors", OWNER, ["SELECT"], column="id")
    entry("column", "finance", "ledger", "entries", "idv_auditors", OWNER, ["SELECT"], column="amount")
    entry("column", "finance", "ledger", "entries", "idv_auditors", OWNER, ["UPDATE"], column="note")
    entry("relation", "finance", "ledger", "v_balances", "PUBLIC", OWNER, ["SELECT"])
    entry("relation", "finance", "ledger", "v_balances", OWNER, OWNER, ALL_TABLE)
    entry("relation", "finance", "ledger", "entry_seq", "idv_writers", OWNER, ["USAGE"])
    entry("relation", "finance", "ledger", "entry_seq", OWNER, OWNER, ["SELECT", "UPDATE", "USAGE"])
    policies = [
        {"database": "finance", "schema": "ledger", "relation": "entries", "name": "p_readers", "command": "select",
         "permissive": True, "roles": ["idv_readers"], "has_using": True, "has_with_check": False},
        {"database": "finance", "schema": "ledger", "relation": "entries", "name": "p_writers", "command": "update",
         "permissive": False, "roles": ["idv_auditors", "idv_writers"], "has_using": True, "has_with_check": True},
        {"database": "finance", "schema": "ledger", "relation": "entries", "name": "p_public", "command": "insert",
         "permissive": True, "roles": [], "has_using": False, "has_with_check": True},
    ]
    default_acls = [
        {"database": "finance", "role": OWNER, "schema": "ledger", "object_type": "tables",
         "acl": [{"grantee": "idv_auditors", "grantor": OWNER, "privileges": ["SELECT"], "grantable": []}]},
        {"database": "finance", "role": OWNER, "schema": None, "object_type": "functions",
         "acl": [{"grantee": OWNER, "grantor": OWNER, "privileges": ["EXECUTE"], "grantable": []}]},
    ]

    # analytics: one covered schema.
    sql += ["\\connect analytics", "SET client_min_messages = warning;",
            f"CREATE SCHEMA reports AUTHORIZATION {quote(ANALYTICS_OWNER)};",
            "REVOKE CREATE ON SCHEMA public FROM PUBLIC;",
            f"SET ROLE {quote(ANALYTICS_OWNER)};",
            "CREATE TABLE reports.kpis (name text, value numeric);",
            "CREATE VIEW reports.v_kpis AS SELECT name FROM reports.kpis;",
            f"GRANT USAGE ON SCHEMA reports TO {quote('idv_auditors')};",
            f"GRANT SELECT ON reports.kpis, reports.v_kpis TO {quote('idv_auditors')};",
            "RESET ROLE;"]
    schemas_eval.append({"database": "analytics", "name": "reports", "owner": ANALYTICS_OWNER})
    relation("analytics", "reports", "kpis", "table", ANALYTICS_OWNER, "explicit")
    relation("analytics", "reports", "v_kpis", "view", ANALYTICS_OWNER, "explicit")
    entry("schema", "analytics", None, "reports", "idv_auditors", ANALYTICS_OWNER, ["USAGE"])
    entry("schema", "analytics", None, "reports", ANALYTICS_OWNER, ANALYTICS_OWNER, ["CREATE", "USAGE"])
    for name in ("kpis", "v_kpis"):
        entry("relation", "analytics", "reports", name, "idv_auditors", ANALYTICS_OWNER, ["SELECT"])
        entry("relation", "analytics", "reports", name, ANALYTICS_OWNER, ANALYTICS_OWNER, ALL_TABLE)

    # outside_db: never covered; the discovery identity has no CONNECT privilege on it.
    sql += ["\\connect " + OUTSIDE_DATABASE, "SET client_min_messages = warning;",
            f"CREATE SCHEMA outside AUTHORIZATION {quote('idv_outside_admin')};",
            f"SET ROLE {quote('idv_outside_admin')};",
            "CREATE TABLE outside.everything (value text);",
            f"INSERT INTO outside.everything VALUES ({literal(canaries['row'])});",
            "GRANT ALL ON outside.everything TO PUBLIC;",
            "RESET ROLE;"]

    evaluation = {
        "schema": EVALUATION_SCHEMA,
        "source": SOURCE_KEY,
        "databases": DATABASES,
        "schemas": COVERED_SCHEMAS,
        "uncovered": {"databases": [OUTSIDE_DATABASE], "schemas": UNCOVERED_SCHEMAS},
        "discovery_role": DISCOVERY_ROLE,
        "roles": sorted(roles.values(), key=lambda r: r["name"]),
        "memberships": sorted(memberships, key=lambda m: (m["member"], m["role"], m["grantor"])),
        "database_objects": databases_eval,
        "schema_objects": sorted(schemas_eval, key=lambda s: (s["database"], s["name"])),
        "relations": sorted(relations, key=lambda r: (r["database"], r["schema"], r["name"])),
        "acl": sorted(acl, key=lambda e: (e["object_kind"], e["database"], e["schema"] or "", e["name"], e["column"] or "",
                                          e["grantee"], e["grantor"])),
        "policies": policies,
        "default_acls": default_acls,
        "dataset_grants_not_representable": not_representable,
        "never_observed": {"databases": [OUTSIDE_DATABASE], "schemas": ["restricted"],
                           "relations": ["salaries", "everything"], "values": sorted(canaries.values())},
    }
    return "\n".join(sql) + "\n", evaluation


def export_postgresql(dataset: Path, output: Path, evaluation_dir: Path, force: bool = False) -> dict[str, str]:
    """Writes fixtures.sql to ``output`` and evaluation.json to ``evaluation_dir``; returns their SHA-256."""
    dataset, output, evaluation_dir = Path(dataset), Path(output), Path(evaluation_dir)
    if output.resolve() == evaluation_dir.resolve():
        raise so.ConfigurationError("the fixtures and the evaluation manifest must be in different directories")
    problems = so.validate_directory(dataset)
    if problems:
        raise so.ConfigurationError(f"{dataset} is not a valid dataset ({len(problems)} problem(s))")
    for directory, name in ((output, FIXTURES_FILE), (evaluation_dir, EVALUATION_FILE)):
        if directory.exists() and any(directory.iterdir()):
            present = {p.name for p in directory.iterdir()}
            if present != {name}:
                raise so.ConfigurationError(f"{directory} holds other files; refusing to write there")
            if not force:
                raise so.ConfigurationError(f"{directory} already holds {name}; pass --force to replace it")
    organization = json.loads((dataset / "organization.json").read_bytes())
    script, evaluation = postgresql_fixtures(organization)
    files = {output / FIXTURES_FILE: script.encode("utf-8"), evaluation_dir / EVALUATION_FILE: so.canonical_bytes(evaluation)}
    digests = {}
    for path, data in files.items():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        digests[str(path)] = hashlib.sha256(data).hexdigest()
    return digests
