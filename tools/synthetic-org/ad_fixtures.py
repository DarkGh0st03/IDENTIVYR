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

M1.4c adds the identity cases of the expected-results matrix (ADR-043): a second account carrying a person's
employee number (C-04, two legitimate accounts), a duplicate carrying another person's (C-04B, a fraudulent
duplicate: the same evidence), an account whose two identifier attributes name two people (C-05), one whose
employee number is in no HR record (C-08), and a service-principal account carrying the employee number of
a person whose own account lacks the attribute (C-18). The evaluation manifest's ``identity_cases`` say what
the correlation must conclude and who, by construction, owns each account; they are never given to the
evaluator. Their owners are fixed by this file's construction, not read from ``ground-truth.json``.

Kept apart from the baseline, ``adversarial.ldif`` holds one adversarial account (C-61, a unique spoof): an
account carrying the employee number of an active person whom no directory account represents, so that it
is that number's only claimant, while the manifest's ``adversarial`` section states, independently of any
evaluation, that no person owns it. Under the laboratory trust model the trusted binding confirms it: the
comparison must report that confirmation as a false definitive association. The lab adds it only after the
baseline has been evaluated, and judges it separately (``identity_adversarial.py``). An ownership
declaration is not, by itself, independent evidence of an account-to-person association; this case does
not model one.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import synthetic_org as so

FIXTURES_FILE = "fixtures.ldif"
ADVERSARIAL_FILE = "adversarial.ldif"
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

    def user(sam: str, parent: str, enabled: bool, employee: str | None = None, spn: str | None = None, covered=True,
             employee_number: str | None = None) -> None:
        dn = f"CN={sam},{parent}"
        uac = NORMAL | (0 if enabled else DISABLED)
        attributes = ["objectClass: user", f"sAMAccountName: {sam}", f"userPrincipalName: {sam}@{UPN_SUFFIX}",
                      f"userAccountControl: {uac}"]
        if employee:
            attributes += [f"employeeID: {employee}", f"employeeNumber: {employee_number or employee}"]
        if spn:
            attributes.append(f"servicePrincipalName: {spn}")
        record(dn, *attributes)
        dns[sam] = dn
        if covered:
            objects[sam] = {"type": "ad.user", "dn": dn, "disabled": not enabled, "employee_id": employee,
                            "employee_number": (employee_number or employee) if employee else None,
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
    identity_cases = _identity_cases(accounts, organization["hr_records"], people, user)
    adversarial = _adversarial_case(accounts, organization["hr_records"], people, identity_cases)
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
        "identity_cases": identity_cases,
        "adversarial": adversarial,
        "primary_group_change": {"account": account, "group": primary, "account_dn": dns[account], "group_dn": dns[primary]},
        "counts": {"users": sum(1 for o in objects.values() if o["type"] == "ad.user"),
                   "computers": sum(1 for o in objects.values() if o["type"] == "ad.computer"),
                   "groups": len(group_members), "organizational_units": len(organizational_units),
                   "direct_memberships": sum(len(v) for v in group_members.values()),
                   "dataset_memberships_not_representable": not_representable},
    }
    return "\n".join(ldif) + "\n", evaluation


UNKNOWN_EMPLOYEE = "E999999"


def _identity_cases(accounts: list[dict], hr_records: list[dict], people: str, user) -> list[dict]:
    """Adds the M1.4c identity fixtures; returns the evaluation entries (ADR-043; matrix C-04 to C-18)."""
    numbered = [a for a in accounts if a["enabled"] and a["attributes"].get("employee_number")]
    carried = {a["attributes"].get("employee_number") for a in accounts}
    uncarried = sorted(p["employee_number"] for p in hr_records
                       if p["employment_status"] == "active" and p["employee_number"] not in carried)
    if len(numbered) < 4 or not uncarried:
        return []
    n = [a["attributes"]["employee_number"] for a in numbered[:4]]
    cases = []

    def case(matrix, sam, outcome, owner, seeded_ambiguity, note):
        cases.append({"case": matrix, "sam": sam, "expected_outcome": outcome, "true_owner_employee_number": owner,
                      "seeded_ambiguity": seeded_ambiguity, "note": note})

    # C-04: a second, legitimate account of the person with n[0]; both claim n[0].
    user("idv-c04-admin", people, True, n[0])
    case("C-04", "idv-c04-admin", "AMBIGUOUS", n[0], True, "second account of the same person")
    case("C-04", numbered[0]["login"], "AMBIGUOUS", n[0], True, "the person's own account, now one of two claimants")
    # C-04B: a duplicate carrying n[1] that the person does not own: the evidence is the same as C-04.
    user("idv-c04b-dup", people, True, n[1])
    case("C-04B", "idv-c04b-dup", "AMBIGUOUS", None, True, "fraudulent duplicate, indistinguishable from C-04")
    case("C-04B", numbered[1]["login"], "AMBIGUOUS", n[1], True, "the person's own account, now one of two claimants")
    # C-05: two identifier attributes naming two people; it claims both numbers.
    user("idv-c05-disagree", people, True, n[2], employee_number=n[3])
    case("C-05", "idv-c05-disagree", "AMBIGUOUS", None, True, "identifier attributes disagree")
    case("C-05", numbered[2]["login"], "AMBIGUOUS", n[2], True, "claimed also by idv-c05-disagree")
    case("C-05", numbered[3]["login"], "AMBIGUOUS", n[3], True, "claimed also by idv-c05-disagree")
    # C-08: an employee number in no HR record.
    user("idv-c08-unknown", people, True, UNKNOWN_EMPLOYEE)
    case("C-08", "idv-c08-unknown", "UNRESOLVED", None, False, "references an unknown identity")
    # C-18: a service-principal account issued, by construction, to an active person whose number no other
    # directory account carries: the only claimant, so associated, with the service indicator kept.
    owner = uncarried[0]
    user("idv-c18-spn", people, True, owner, spn=f"HTTP/idv-c18.{UPN_SUFFIX}")
    case("C-18", "idv-c18-spn", "CONFIRMED", owner, False, "service indicator present; associated, not concluded human")
    return cases


def _adversarial_case(accounts: list[dict], hr_records: list[dict], people: str, identity_cases: list[dict]) -> dict:
    """The separate adversarial section of the manifest (C-61): a unique spoof, never part of the baseline."""
    carried = {a["attributes"].get("employee_number") for a in accounts}
    used = {c["true_owner_employee_number"] for c in identity_cases}
    spoofable = sorted(p["employee_number"] for p in hr_records
                       if p["employment_status"] == "active" and p["employee_number"] not in carried | used)
    if not spoofable or not identity_cases:
        return {"objects": {}, "identity_cases": []}
    number, sam = spoofable[0], "idv-adv-spoof"
    dn = f"CN={sam},{people}"
    return {
        "file": ADVERSARIAL_FILE,
        "objects": {sam: {"type": "ad.user", "dn": dn, "disabled": False, "employee_id": number, "employee_number": number,
                          "upn": f"{sam}@{UPN_SUFFIX}", "has_spn": False, "primary_group": "Domain Users"}},
        "identity_cases": [{"case": "C-61", "sam": sam, "expected_outcome": "CONFIRMED", "true_owner_employee_number": None,
                            "seeded_ambiguity": False, "expected_comparator_defect": "false-definitive-association",
                            "claimed_employee_number": number,
                            "note": "unique spoof: the only claimant of an active person's number; no person owns it"}],
    }


def adversarial_ldif(evaluation: dict) -> str:
    """The LDIF of the manifest's adversarial section (added by the lab only after the baseline)."""
    out = []
    for sam, o in sorted(evaluation.get("adversarial", {}).get("objects", {}).items()):
        out += [f"dn: {o['dn']}", "objectClass: user", f"sAMAccountName: {sam}", f"userPrincipalName: {o['upn']}",
                f"userAccountControl: {NORMAL | (DISABLED if o['disabled'] else 0)}",
                f"employeeID: {o['employee_id']}", f"employeeNumber: {o['employee_number']}", ""]
    return "\n".join(out) + ("\n" if out else "")


def export_active_directory(dataset: Path, output: Path, evaluation_dir: Path, force: bool = False) -> dict[str, str]:
    """Writes fixtures.ldif and adversarial.ldif to ``output`` and evaluation.json to ``evaluation_dir``; returns
    their SHA-256."""
    dataset, output, evaluation_dir = Path(dataset), Path(output), Path(evaluation_dir)
    if output.resolve() == evaluation_dir.resolve():
        raise so.ConfigurationError("the fixtures and the evaluation manifest must be in different directories")
    problems = so.validate_directory(dataset)
    if problems:
        raise so.ConfigurationError(f"{dataset} is not a valid dataset ({len(problems)} problem(s))")
    for directory, names in ((output, {FIXTURES_FILE, ADVERSARIAL_FILE}), (evaluation_dir, {EVALUATION_FILE})):
        if directory.exists() and any(directory.iterdir()):
            present = {p.name for p in directory.iterdir()}
            if not present <= names:
                raise so.ConfigurationError(f"{directory} holds other files; refusing to write there")
            if not force:
                raise so.ConfigurationError(f"{directory} already holds {', '.join(sorted(present))}; pass --force to replace it")
    organization = json.loads((dataset / "organization.json").read_bytes())
    ldif, evaluation = active_directory_fixtures(organization)
    files = {output / FIXTURES_FILE: ldif.encode("utf-8"), output / ADVERSARIAL_FILE: adversarial_ldif(evaluation).encode("utf-8"),
             evaluation_dir / EVALUATION_FILE: so.canonical_bytes(evaluation)}
    digests = {}
    for path, data in files.items():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        digests[str(path)] = hashlib.sha256(data).hexdigest()
    return digests
