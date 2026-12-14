"""Active Directory fixtures of the synthetic organization (M1.3; ADR-040).

``export_active_directory`` turns a validated dataset into two files in two different directories:

  * ``fixtures.ldif``: LDIF records added to the lab's Samba AD domain controller by the lab's
    provisioning identity (local root on the DC's database, through ``docker exec`` and ``ldbadd``). The
    connector never reads it. It holds no password: fixture accounts have none and cannot log in.
  * ``evaluation.json``: what discovery is expected to find, for comparison after a run. It is evaluation
    ground truth: it is never given to the connector or the read plane.

Derived from ``organization.json`` only (never ``ground-truth.json``): the ``ad`` source system's accounts
become users of ``OU=People`` (enabled or disabled as in the dataset; ``employeeID`` and
``employeeNumber`` from the employee number, which orphan accounts lack), its groups become global
security groups of ``OU=Groups`` with their direct members, and each department gets a nested group
holding that department's groups (as in E-02a). Memberships of accounts of other source systems cannot
exist in the directory and are only counted.

On top of the dataset, a fixed set of directory cases the connector must report exactly: service accounts
with and without a service principal name, one disabled; computer accounts, one disabled; a second
nesting level (a universal group of the department groups); a large group (every user, read in several
range windows); a universal distribution group and a domain-local group; an empty group; a member
outside the covered subtree; and a non-default primary group (applied by the lab after the import, as it
needs the group's RID).
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import synthetic_org as so

FIXTURES_FILE = "fixtures.ldif"
EVALUATION_FILE = "evaluation.json"
DOMAIN = "DC=lab,DC=identivyr,DC=test"
ROOT = f"OU=IDV-Sample-Bank,{DOMAIN}"
OUTSIDE = f"OU=Outside,{DOMAIN}"
UPN_SUFFIX = "lab.identivyr.test"
GLOBAL_SECURITY = -2147483646
DOMAIN_LOCAL_SECURITY = -2147483644
UNIVERSAL_SECURITY = -2147483640
UNIVERSAL_DISTRIBUTION = 8
NORMAL, DISABLED, WORKSTATION = 512, 2, 4096
SERVICE_PRIMARY_GROUP = ("svc-batch-payments", "grp-service-accounts")


def _scope(group_type: int) -> tuple[str, bool]:
    t = group_type & 0xFFFFFFFF
    scope = "global" if t & 2 else "domain-local" if t & 4 else "universal" if t & 8 else "unknown"
    return scope, bool(t & 0x80000000)


def active_directory_fixtures(organization: dict) -> tuple[str, dict]:
    keys = {s["id"]: s["key"] for s in organization["source_systems"]}
    accounts = sorted((a for a in organization["accounts"] if keys[a["source_system_id"]] == "ad"), key=lambda a: a["login"])
    groups = sorted((g for g in organization["groups"] if keys[g["source_system_id"]] == "ad"), key=lambda g: g["name"])
    departments = {d["id"]: d for d in organization["organization"]["departments"]}
    by_account = {a["id"]: a for a in accounts}
    by_group = {g["id"]: g for g in groups}
    members: dict[str, set[str]] = {}
    not_representable = 0
    for m in organization["memberships"]:
        if m["group_id"] not in by_group:
            continue
        if m["account_id"] in by_account:
            members.setdefault(by_group[m["group_id"]]["name"], set()).add(by_account[m["account_id"]]["login"])
        else:
            not_representable += 1

    ldif: list[str] = []
    objects: dict[str, dict] = {}
    dns: dict[str, str] = {}
    group_members: dict[str, list[str]] = {}

    def record(dn: str, *attributes: str) -> None:
        ldif.append(f"dn: {dn}")
        ldif.extend(attributes)
        ldif.append("")

    def ou(name: str, parent: str = ROOT) -> str:
        dn = f"OU={name},{parent}"
        record(dn, "objectClass: organizationalUnit")
        return dn

    def user(sam: str, parent: str, enabled: bool, employee: str | None = None, spn: str | None = None, covered=True) -> None:
        dn = f"CN={sam},{parent}"
        uac = NORMAL | (0 if enabled else DISABLED)
        attributes = ["objectClass: user", f"sAMAccountName: {sam}", f"userPrincipalName: {sam}@{UPN_SUFFIX}",
                      f"userAccountControl: {uac}"]
        if employee:
            attributes += [f"employeeID: {employee}", f"employeeNumber: {employee}"]
        if spn:
            attributes.append(f"servicePrincipalName: {spn}")
        record(dn, *attributes)
        dns[sam] = dn
        if covered:
            objects[sam] = {"type": "ad.user", "dn": dn, "disabled": not enabled, "employee_id": employee,
                            "upn": f"{sam}@{UPN_SUFFIX}", "has_spn": spn is not None, "primary_group": "Domain Users"}

    def computer(name: str, enabled: bool) -> None:
        sam = f"{name}$"
        dn = f"CN={name},OU=Computers,{ROOT}"
        host = f"{name.lower()}.{UPN_SUFFIX}"
        record(dn, "objectClass: computer", f"sAMAccountName: {sam}", f"dNSHostName: {host}",
               f"userAccountControl: {WORKSTATION | (0 if enabled else DISABLED)}")
        dns[sam] = dn
        objects[sam] = {"type": "ad.computer", "dn": dn, "disabled": not enabled, "dns_host_name": host,
                        "primary_group": "Domain Computers"}

    def group(sam: str, group_type: int, member_sams: list[str]) -> None:
        dn = f"CN={sam},OU=Groups,{ROOT}"
        ordered = sorted(set(member_sams))
        record(dn, "objectClass: group", f"sAMAccountName: {sam}", f"groupType: {group_type}",
               *[f"member: {dns[m]}" for m in ordered])
        dns[sam] = dn
        scope, security = _scope(group_type)
        objects[sam] = {"type": "ad.group", "dn": dn, "group_scope": scope, "security_enabled": security}
        group_members[sam] = ordered

    record(ROOT, "objectClass: organizationalUnit")
    record(OUTSIDE, "objectClass: organizationalUnit")
    people, services = ou("People"), ou("Services")
    ou("Groups")
    ou("Computers")
    organizational_units = sorted([ROOT, people, services, f"OU=Groups,{ROOT}", f"OU=Computers,{ROOT}"])

    for a in accounts:
        user(a["login"], people, a["enabled"], a["attributes"].get("employee_number"))
    user("svc-batch-payments", services, True, spn=f"HTTP/batch-payments.{UPN_SUFFIX}")
    user("svc-reporting", services, True, spn=f"MSSQLSvc/reporting.{UPN_SUFFIX}:1433")
    user("svc-legacy-ftp", services, False)
    user("ext-auditor", OUTSIDE, True, covered=False)
    for i in range(1, 5):
        computer(f"WS-{i:04d}", True)
    computer("SRV-APP01", True)
    computer("SRV-OLD01", False)

    by_department: dict[str, list[str]] = {}
    for g in groups:
        group(g["name"], GLOBAL_SECURITY, sorted(members.get(g["name"], set())))
        by_department.setdefault(departments[g["department_id"]]["key"], []).append(g["name"])
    department_groups = []
    for key, names in sorted(by_department.items()):
        group(f"grp-{key}-all", GLOBAL_SECURITY, names)
        department_groups.append(f"grp-{key}-all")
    group("grp-bank-all-departments", UNIVERSAL_SECURITY, department_groups)
    group("grp-all-staff", GLOBAL_SECURITY, [a["login"] for a in accounts])
    group("grp-service-accounts", GLOBAL_SECURITY, ["svc-batch-payments", "svc-reporting"])
    group("grp-workstations", GLOBAL_SECURITY, [f"WS-{i:04d}$" for i in range(1, 5)])
    group("grp-branch-distribution", UNIVERSAL_DISTRIBUTION, [a["login"] for a in accounts[:5]])
    group("grp-local-printers", DOMAIN_LOCAL_SECURITY, ["grp-workstations", accounts[0]["login"]])
    group("grp-orphan-empty", GLOBAL_SECURITY, [])
    group("grp-external-audit", GLOBAL_SECURITY, ["ext-auditor", accounts[1]["login"]])

    # The non-default primary group (applied by the lab after the import). In AD the primary group is not
    # a value of the group's member attribute: once it is the primary group, the account is not listed there.
    account, primary = SERVICE_PRIMARY_GROUP
    objects[account]["primary_group"] = primary
    group_members[primary] = [m for m in group_members[primary] if m != account]

    evaluation = {
        "base_dn": ROOT,
        "domain": DOMAIN,
        "objects": objects,
        "organizational_units": organizational_units,
        "members": group_members,
        "outside_members": {"grp-external-audit": ["ext-auditor"]},
        "never_observed": ["ext-auditor"],
        "primary_group_change": {"account": account, "group": primary, "account_dn": dns[account], "group_dn": dns[primary]},
        "counts": {"users": sum(1 for o in objects.values() if o["type"] == "ad.user"),
                   "computers": sum(1 for o in objects.values() if o["type"] == "ad.computer"),
                   "groups": len(group_members), "organizational_units": len(organizational_units),
                   "direct_memberships": sum(len(v) for v in group_members.values()),
                   "dataset_memberships_not_representable": not_representable},
    }
    return "\n".join(ldif) + "\n", evaluation


def export_active_directory(dataset: Path, output: Path, evaluation_dir: Path, force: bool = False) -> dict[str, str]:
    """Writes fixtures.ldif to ``output`` and evaluation.json to ``evaluation_dir``; returns their SHA-256."""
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
    ldif, evaluation = active_directory_fixtures(organization)
    files = {output / FIXTURES_FILE: ldif.encode("utf-8"), evaluation_dir / EVALUATION_FILE: so.canonical_bytes(evaluation)}
    digests = {}
    for path, data in files.items():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        digests[str(path)] = hashlib.sha256(data).hexdigest()
    return digests
