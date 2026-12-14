"""Deterministic synthetic organization generator v0 (M0.3; OR-006).

Generates a fictional financial enterprise as the *source systems* of the IDENTIVYR lab would expose
it: HR records, directory and application accounts, groups, non-human identities with credential
metadata, resources, group memberships and permission grants. A separate ground-truth file holds
what the sources do not state: the true owner of every account and the findings seeded into the data
(orphan and dormant accounts, NHIs without owner, stale credentials, separation-of-duties conflicts).

Source fixtures are not the unified identity model. Accounts refer to people only through the
attributes a real source would hold (an e-mail address, an employee number, sometimes nothing), so
correlating them into identities remains the job of discovery (M1). The ground truth exists to
evaluate that work and must never be fed to it.

Properties:
  * deterministic: every value derives from SHA-256(seed, stream, counter); same configuration and
    seed, byte-identical output, on any platform and Python version (3.11+);
  * stable ids: an entity's id depends on the seed, its kind and its ordinal only, so it does not
    change when the sizes of other kinds change;
  * fictional: generated syllable names, the reserved ".example" domain, no addresses, phone
    numbers, birth dates, national identifiers, real credentials or secret material;
  * schema-versioned: organization "identivyr.synthetic-org/v1", ground truth
    "identivyr.synthetic-org-ground-truth/v1", manifest "identivyr.synthetic-org-manifest/v1".

Standard library only. Decisions: docs/05-architecture-design/adr/ADR-036-synthetic-organization-and-lab-lifecycle.md
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import uuid
from dataclasses import dataclass, field
from pathlib import Path

GENERATOR_VERSION = "0.1.0"
SCHEMA = "identivyr.synthetic-org/v1"
GROUND_TRUTH_SCHEMA = "identivyr.synthetic-org-ground-truth/v1"
MANIFEST_SCHEMA = "identivyr.synthetic-org-manifest/v1"
NAMESPACE = uuid.UUID("5f1d7c2e-3a4b-5c6d-8e9f-0a1b2c3d4e5f")
DOMAIN = "idv-sample-bank.example"
ORGANIZATION_NAME = "IDV Sample Bank (fictional)"
DEFAULT_REFERENCE_DATE = "2026-12-01"
DORMANT_DAYS = 180
ROTATION_DAYS = 90
SOD_PERMISSIONS = ("payments.create", "payments.approve")

# Sizes of the validation profiles (docs/03-requirements-analysis/priorita-validazione-e-tracciabilita.md).
# "relationships" counts access relationships: group memberships plus permission grants.
PROFILES = {
    "small": {"humans": 100, "nhi": 100, "accounts": 500, "resources": 500, "relationships": 5000, "groups": 50},
    "medium": {"humans": 1000, "nhi": 1000, "accounts": 5000, "resources": 5000, "relationships": 50000, "groups": 500},
    "large": {"humans": 10000, "nhi": 10000, "accounts": 50000, "resources": 50000, "relationships": 500000, "groups": 5000},
}
MAX_SIZE = 1_000_000

# key, name, share of the workforce (percent)
DEPARTMENTS = [
    ("hr", "Human Resources", 10),
    ("finance", "Finance", 20),
    ("it-operations", "IT Operations", 15),
    ("engineering", "Engineering", 30),
    ("security", "Security", 12),
    ("audit-compliance", "Audit and Compliance", 13),
]

# key, name, kind, authoritative for, owning department
SOURCE_SYSTEMS = [
    ("hr", "HR system", "hr", ["employment-status", "department", "manager"], "hr"),
    ("ad", "Enterprise directory", "directory", ["accounts", "groups"], "it-operations"),
    ("keycloak-enterprise", "Enterprise SSO", "identity-provider", ["sso-accounts"], "security"),
    ("kubernetes", "Kubernetes cluster", "workload-platform", ["service-accounts"], "engineering"),
    ("spire", "SPIFFE/SPIRE", "workload-identity", ["workload-identities"], "security"),
    ("openbao", "Secrets manager", "secrets-manager", ["credential-metadata"], "security"),
    ("hr-portal", "HR Portal", "application", [], "hr"),
    ("finance-api", "Finance API", "application", [], "finance"),
    ("infra-admin-api", "Infrastructure Administration API", "application", [], "it-operations"),
    ("reporting-service", "Reporting Service", "application", [], "finance"),
    ("deployment-pipeline", "Deployment Pipeline", "ci-cd", [], "engineering"),
    ("finance-db", "Finance database", "database", [], "finance"),
]
SYSTEM_DEPARTMENT = {key: dkey for key, _, _, _, dkey in SOURCE_SYSTEMS}
APPLICATION_SYSTEMS = ["hr-portal", "finance-api", "infra-admin-api", "reporting-service", "finance-db"]

# Named application permissions: system, permission, sensitivity, owning department.
NAMED_RESOURCES = [
    ("finance-api", "payments.create", "critical", "finance"),
    ("finance-api", "payments.approve", "critical", "finance"),
    ("finance-api", "vendors.manage", "high", "finance"),
    ("finance-api", "ledger.read", "medium", "finance"),
    ("hr-portal", "employee.read", "medium", "hr"),
    ("hr-portal", "employee.update", "high", "hr"),
    ("hr-portal", "compensation.read", "high", "hr"),
    ("infra-admin-api", "hosts.read", "low", "it-operations"),
    ("infra-admin-api", "hosts.restart", "high", "it-operations"),
    ("infra-admin-api", "hosts.admin", "critical", "it-operations"),
    ("reporting-service", "report.run", "low", "finance"),
    ("reporting-service", "report.export", "medium", "finance"),
    ("deployment-pipeline", "pipeline.deploy-production", "critical", "engineering"),
    ("finance-db", "schema.payments", "critical", "finance"),
]
# Generic resources, by system: resource type, name stem, sensitivities to draw from.
GENERIC_RESOURCES = [
    ("ad", "file-share", "share", ["low", "medium", "high"]),
    ("kubernetes", "namespace", "ns", ["low", "medium", "high"]),
    ("openbao", "secret-path", "kv", ["high", "critical"]),
    ("finance-db", "table", "tbl", ["medium", "high", "critical"]),
    ("reporting-service", "report", "rpt", ["low", "medium"]),
    ("deployment-pipeline", "repository", "repo", ["medium", "high"]),
]
NHI_TYPES = [
    # type, source system, credential type
    ("kubernetes-service-account", "kubernetes", "projected-token"),
    ("spiffe-workload", "spire", "x509-svid"),
    ("oauth-client", "keycloak-enterprise", "client-secret"),
    ("approle", "openbao", "secret-id"),
    ("database-user", "finance-db", "password"),
    ("ci-pipeline-identity", "deployment-pipeline", "oidc-federation"),
]
SYLLABLES = ["ka", "lo", "mi", "ren", "sa", "tor", "vel", "zu", "an", "bri", "do", "fen", "gal", "hi", "jo", "kes",
             "lin", "mar", "nu", "or", "pa", "qui", "ro", "sel", "ta", "ul", "vi", "wen", "xa", "yo", "zel", "ber"]
TITLES = ["Analyst", "Specialist", "Engineer", "Officer", "Associate", "Lead", "Coordinator", "Consultant"]


class ConfigurationError(ValueError):
    """The requested configuration cannot produce a consistent organization."""


@dataclass(frozen=True)
class Config:
    seed: int
    profile: str
    humans: int
    nhi: int
    accounts: int
    resources: int
    relationships: int
    groups: int
    reference_date: str = DEFAULT_REFERENCE_DATE
    overrides: tuple = field(default_factory=tuple)

    @staticmethod
    def of(profile: str, seed: int, reference_date: str = DEFAULT_REFERENCE_DATE, **sizes) -> "Config":
        if profile not in PROFILES:
            raise ConfigurationError(f"unknown profile '{profile}' (known: {', '.join(PROFILES)})")
        if isinstance(seed, bool) or not isinstance(seed, int) or not 0 <= seed < 2**63:
            raise ConfigurationError("seed must be an integer between 0 and 2^63-1")
        values = dict(PROFILES[profile])
        overrides = []
        for key, value in sizes.items():
            if value is None:
                continue
            if key not in values:
                raise ConfigurationError(f"unknown size '{key}'")
            values[key] = value
            overrides.append((key, value))
        config = Config(seed=seed, profile=profile, reference_date=reference_date, overrides=tuple(sorted(overrides)), **values)
        config.check()
        return config

    def sizes(self) -> dict:
        return {k: getattr(self, k) for k in PROFILES["small"]}

    def scenario_count(self) -> int:
        """How many instances of each seeded finding: about 3 for the Small profile."""
        return max(1, self.humans // 33)

    def check(self) -> None:
        for key, value in self.sizes().items():
            if isinstance(value, bool) or not isinstance(value, int) or value < 1 or value > MAX_SIZE:
                raise ConfigurationError(f"{key} must be an integer between 1 and {MAX_SIZE}")
        try:
            dt.date.fromisoformat(self.reference_date)
        except (TypeError, ValueError):
            raise ConfigurationError("reference date must be YYYY-MM-DD") from None
        k = self.scenario_count()
        if self.humans < 4 * len(DEPARTMENTS):
            raise ConfigurationError(f"humans must be at least {4 * len(DEPARTMENTS)} (four per department)")
        if self.humans < 6 * k:
            raise ConfigurationError("too few humans for the seeded scenarios")
        if self.nhi < 3 * k:
            raise ConfigurationError(f"nhi must be at least {3 * k} for the seeded scenarios")
        minimum_accounts = 2 * self.humans + self.nhi + k
        if self.accounts < minimum_accounts:
            raise ConfigurationError(
                f"accounts must be at least {minimum_accounts}: two per human (directory and SSO), one per NHI, "
                f"and {k} orphan account(s)")
        if self.resources < len(NAMED_RESOURCES) + len(GENERIC_RESOURCES):
            raise ConfigurationError(f"resources must be at least {len(NAMED_RESOURCES) + len(GENERIC_RESOURCES)}")
        if self.groups < 2 * len(DEPARTMENTS) + 2:
            raise ConfigurationError(f"groups must be at least {2 * len(DEPARTMENTS) + 2}")
        minimum_relationships = self.humans + 2 * self.groups + 4 * k
        if self.relationships < minimum_relationships:
            raise ConfigurationError(f"relationships must be at least {minimum_relationships} for these sizes")
        if self.relationships > 20 * (self.accounts + self.groups):
            raise ConfigurationError("relationships exceed 20 per account and group; the generator cannot place them")


class Rng:
    """Deterministic random numbers from SHA-256(seed / stream / counter). Not for cryptography."""

    def __init__(self, seed: int, stream: str):
        self._prefix = f"{seed}/{stream}/".encode()
        self._counter = 0

    def _next(self) -> int:
        digest = hashlib.sha256(self._prefix + str(self._counter).encode()).digest()
        self._counter += 1
        return int.from_bytes(digest[:8], "big")

    def below(self, n: int) -> int:
        if n <= 0:
            raise ValueError("n must be positive")
        limit = (2**64 // n) * n  # rejection sampling: no modulo bias
        while True:
            value = self._next()
            if value < limit:
                return value % n

    def choice(self, items):
        return items[self.below(len(items))]

    def chance(self, percent: int) -> bool:
        return self.below(100) < percent

    def sample(self, items, k: int) -> list:
        pool = list(items)
        k = min(k, len(pool))
        for i in range(k):
            j = i + self.below(len(pool) - i)
            pool[i], pool[j] = pool[j], pool[i]
        return pool[:k]


def stable_id(seed: int, kind: str, key) -> str:
    return str(uuid.uuid5(NAMESPACE, f"{seed}/{kind}/{key}"))


def _iso(day: dt.date, seconds: int = 0) -> str:
    moment = dt.datetime.combine(day, dt.time(0, 0), tzinfo=dt.timezone.utc) + dt.timedelta(seconds=seconds)
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def _name(rng: Rng, syllables: int) -> str:
    return "".join(rng.choice(SYLLABLES) for _ in range(syllables)).capitalize()


def _allocate(total: int, weights: list[int]) -> list[int]:
    """Largest-remainder allocation with at least 4 per bucket."""
    base = [4] * len(weights)
    rest = total - sum(base)
    shares = [rest * w / sum(weights) for w in weights]
    counts = [int(s) for s in shares]
    order = sorted(range(len(weights)), key=lambda i: (-(shares[i] - counts[i]), i))
    for i in order[: rest - sum(counts)]:
        counts[i] += 1
    return [b + c for b, c in zip(base, counts)]


def generate(config: Config) -> tuple[dict, dict]:
    """Returns (organization, ground truth). Pure function of the configuration."""
    seed = config.seed
    ref = dt.date.fromisoformat(config.reference_date)
    k = config.scenario_count()
    sid = lambda kind, key: stable_id(seed, kind, key)  # noqa: E731

    systems = {key: sid("source-system", key) for key, *_ in SOURCE_SYSTEMS}
    departments = []
    dept_ids = {key: sid("department", key) for key, _, _ in DEPARTMENTS}

    # --- People (HR records) --------------------------------------------------------------------
    people = []
    counts = _allocate(config.humans, [w for _, _, w in DEPARTMENTS])
    ordinal = 0
    for (dkey, dname, _), count in zip(DEPARTMENTS, counts):
        members = []
        for j in range(count):
            ordinal += 1
            rng = Rng(seed, f"human/{ordinal}")
            given, family = _name(rng, 2), _name(rng, 2 + rng.below(2))
            number = f"E{ordinal:06d}"
            manager = None
            if j > 0:
                manager = members[0]["employee_number"] if j <= 4 else members[(j - 1) // 4]["employee_number"]
            hired = ref - dt.timedelta(days=30 + rng.below(3650))
            people.append(person := {
                "id": sid("human", ordinal),
                "employee_number": number,
                "given_name": given,
                "family_name": family,
                "display_name": f"{given} {family}",
                "email": f"{given.lower()}.{family.lower()}.{ordinal}@{DOMAIN}",
                "department_id": dept_ids[dkey],
                "title": ("Head of " + dname) if j == 0 else rng.choice(TITLES),
                "manager_employee_number": manager,
                "employment_status": "active",
                "hire_date": hired.isoformat(),
                "termination_date": None,
            })
            members.append(person)
        departments.append({"id": dept_ids[dkey], "key": dkey, "name": dname,
                            "head_employee_number": members[0]["employee_number"]})

    by_number = {p["employee_number"]: p for p in people}
    dept_members = {d["id"]: [p for p in people if p["department_id"] == d["id"]] for d in departments}
    heads = {d["head_employee_number"] for d in departments}

    # Terminations: never a department head or a manager of others.
    managers = {p["manager_employee_number"] for p in people if p["manager_employee_number"]}
    leavable = [p for p in people if p["employee_number"] not in heads and p["employee_number"] not in managers]
    scenario_rng = Rng(seed, "scenarios")
    picked = scenario_rng.sample(leavable, 2 * k + max(1, config.humans // 25))
    terminated_with_access = picked[:k]          # seeded: terminated, account still enabled
    nhi_owner_leavers = picked[k:2 * k]          # seeded: terminated owners of NHIs
    other_leavers = picked[2 * k:]               # terminated, deprovisioned correctly
    for p in picked:
        p["employment_status"] = "terminated"
        days = 10 + Rng(seed, f"termination/{p['employee_number']}").below(200)
        p["termination_date"] = (ref - dt.timedelta(days=days)).isoformat()
    active = [p for p in people if p["employment_status"] == "active"]
    leaver_numbers = {p["employee_number"] for p in terminated_with_access}
    active_by_dept = {d["id"]: [p for p in dept_members[d["id"]] if p["employment_status"] == "active"] for d in departments}

    # --- Accounts -------------------------------------------------------------------------------
    accounts, owners = [], []
    account_ordinal = 0

    def add_account(system_key, login, enabled, last_login_days, attributes, owner, kind="user"):
        nonlocal account_ordinal
        account_ordinal += 1
        rng = Rng(seed, f"account/{account_ordinal}")
        account = {
            "id": sid("account", account_ordinal),
            "source_system_id": systems[system_key],
            "native_id": f"{system_key}:{login}",
            "login": login,
            "account_type": kind,
            "enabled": enabled,
            "created_at": _iso(ref - dt.timedelta(days=400 + rng.below(2000))),
            "last_login_at": None if last_login_days is None else _iso(ref - dt.timedelta(days=last_login_days), rng.below(86400)),
            "attributes": attributes,
        }
        accounts.append(account)
        owners.append({"account_id": account["id"], "owner": owner})
        return account

    def recent(stream):
        return Rng(seed, stream).below(60)

    dormant_targets = {p["employee_number"] for p in Rng(seed, "dormant").sample(
        [p for p in active if p["employee_number"] not in heads], k)}
    directory_accounts = {}
    for p in people:
        n = p["employee_number"]
        rng = Rng(seed, f"accounts-of/{n}")
        login = f"{p['given_name'][0].lower()}{p['family_name'].lower()}{int(n[1:])}"
        terminated = p["employment_status"] == "terminated"
        enabled = not terminated or n in leaver_numbers
        last = 200 + rng.below(300) if n in dormant_targets else recent(f"login/ad/{n}")
        if terminated:
            last = 5 + rng.below(30) if enabled else None
        attrs = {"employee_number": n} if not rng.chance(6) else {}  # some directory records lack the attribute
        owner = {"kind": "human", "hr_record_id": p["id"]}
        directory_accounts[n] = add_account("ad", login, enabled, last, attrs, owner)
        add_account("keycloak-enterprise", p["email"], not terminated, None if terminated else recent(f"login/sso/{n}"),
                    {"email": p["email"]}, owner)

    # NHIs (each with one account in its platform) come later; reserve their account slots now.
    nhi_accounts_needed = config.nhi
    orphan_count = k
    extra = config.accounts - len(accounts) - nhi_accounts_needed - orphan_count
    extra_rng = Rng(seed, "app-accounts")
    used_logins = {(a["source_system_id"], a["login"]) for a in accounts}
    app_accounts_by_system = {s: [] for s in APPLICATION_SYSTEMS}
    i = 0
    while extra > 0:
        i += 1
        p = extra_rng.choice(active)
        system = extra_rng.choice(APPLICATION_SYSTEMS)
        login = f"{p['given_name'].lower()}{p['family_name'][0].lower()}{i}"
        if (systems[system], login) in used_logins:
            continue
        used_logins.add((systems[system], login))
        # Application-local accounts: some carry an e-mail address, many only a login.
        attrs = {"email": p["email"]} if extra_rng.chance(50) else {}
        acc = add_account(system, login, True, recent(f"login/app/{i}"), attrs, {"kind": "human", "hr_record_id": p["id"]})
        app_accounts_by_system[system].append(acc)
        extra -= 1
    orphans = []
    for j in range(orphan_count):
        system = APPLICATION_SYSTEMS[j % len(APPLICATION_SYSTEMS)]
        orphans.append(add_account(system, f"legacy-user-{j + 1}", True, recent(f"login/orphan/{j}"), {}, None))

    # --- Non-human identities -------------------------------------------------------------------
    nhis = []
    nhi_rng = Rng(seed, "nhi-scenarios")
    nhi_ordinals = list(range(1, config.nhi + 1))
    unowned = set(nhi_rng.sample(nhi_ordinals, k))
    remaining = [o for o in nhi_ordinals if o not in unowned]
    owned_by_leaver = set(nhi_rng.sample(remaining, k))
    remaining = [o for o in remaining if o not in owned_by_leaver]
    stale = set(nhi_rng.sample(remaining, k))
    eng_and_ops = [p for p in active if p["department_id"] in (dept_ids["engineering"], dept_ids["it-operations"])]
    for o in nhi_ordinals:
        rng = Rng(seed, f"nhi/{o}")
        nhi_type, system, credential_type = NHI_TYPES[(o - 1) % len(NHI_TYPES)]
        name = f"{rng.choice(['payments', 'ledger', 'reports', 'deploy', 'monitor', 'backup', 'hr-sync', 'billing'])}-{nhi_type.split('-')[0]}-{o}"
        if o in unowned:
            owner = None
        elif o in owned_by_leaver:
            owner = nhi_owner_leavers[sorted(owned_by_leaver).index(o) % len(nhi_owner_leavers)]["employee_number"]
        else:
            owner = rng.choice(eng_and_ops)["employee_number"]
        created = ref - dt.timedelta(days=200 + rng.below(900))
        rotated = ref - dt.timedelta(days=(ROTATION_DAYS + 30 + rng.below(400)) if o in stale else rng.below(60))
        account = add_account(system, name, True, recent(f"login/nhi/{o}"), {}, {"kind": "nhi", "nhi_id": sid("nhi", o)},
                              kind="service")
        custodian = by_number[owner]["department_id"] if owner else rng.choice(departments)["id"]
        nhis.append({
            "id": sid("nhi", o),
            "name": name,
            "nhi_type": nhi_type,
            "source_system_id": systems[system],
            "account_id": account["id"],
            "owner_employee_number": owner,
            "custodian_department_id": custodian,
            "credential": {  # metadata only: never a secret value
                "type": credential_type,
                "storage_ref": f"openbao://kv/{system}/{name}" if credential_type in ("client-secret", "secret-id", "password") else None,
                "created_at": _iso(created),
                "last_rotated_at": _iso(rotated),
                "rotation_policy_days": ROTATION_DAYS,
            },
        })

    # --- Groups and resources -------------------------------------------------------------------
    groups = []
    sod_groups = {}
    for perm in SOD_PERMISSIONS:
        gkey = f"finance-{perm.replace('.', '-')}"
        sod_groups[perm] = {"id": sid("group", gkey), "source_system_id": systems["ad"], "native_id": f"ad:grp-{gkey}",
                            "name": f"grp-{gkey}", "department_id": dept_ids["finance"]}
        groups.append(sod_groups[perm])
    for dkey, dname, _ in DEPARTMENTS:
        for role in ("staff", "privileged"):
            gkey = f"{dkey}-{role}"
            groups.append({"id": sid("group", gkey), "source_system_id": systems["ad"], "native_id": f"ad:grp-{gkey}",
                           "name": f"grp-{gkey}", "department_id": dept_ids[dkey]})
    g = 0
    while len(groups) < config.groups:
        g += 1
        rng = Rng(seed, f"group/{g}")
        dkey = rng.choice(DEPARTMENTS)[0]
        gkey = f"{dkey}-team-{g}"
        groups.append({"id": sid("group", gkey), "source_system_id": systems["ad"], "native_id": f"ad:grp-{gkey}",
                       "name": f"grp-{gkey}", "department_id": dept_ids[dkey]})

    resources = []
    for system, perm, sensitivity, dkey in NAMED_RESOURCES:
        rng = Rng(seed, f"resource/{system}/{perm}")
        resources.append({"id": sid("resource", f"{system}/{perm}"), "source_system_id": systems[system],
                          "native_id": f"{system}:{perm}", "name": perm, "resource_type": "application-permission",
                          "sensitivity": sensitivity,
                          "owner_employee_number": rng.choice(active_by_dept[dept_ids[dkey]])["employee_number"]})
    r = 0
    while len(resources) < config.resources:
        r += 1
        rng = Rng(seed, f"resource/{r}")
        system, rtype, stem, sensitivities = GENERIC_RESOURCES[(r - 1) % len(GENERIC_RESOURCES)]
        resources.append({"id": sid("resource", r), "source_system_id": systems[system], "native_id": f"{system}:{stem}-{r}",
                          "name": f"{stem}-{r}", "resource_type": rtype, "sensitivity": rng.choice(sensitivities),
                          "owner_employee_number": rng.choice(active_by_dept[dept_ids[SYSTEM_DEPARTMENT[system]]])["employee_number"]})
    resource_by_native = {res["native_id"]: res for res in resources}

    # --- Access relationships: memberships and grants ---------------------------------------------
    memberships, grants = [], []
    edges = set()

    def member(account, group):
        key = ("m", account["id"], group["id"])
        if key in edges:
            return False
        edges.add(key)
        memberships.append({"id": sid("membership", f"{account['id']}/{group['id']}"), "account_id": account["id"], "group_id": group["id"]})
        return True

    def grant(subject_type, subject, resource, permission="use"):
        key = ("g", subject["id"], resource["id"], permission)
        if key in edges:
            return False
        edges.add(key)
        grants.append({"id": sid("grant", f"{subject['id']}/{resource['id']}/{permission}"), "subject_type": subject_type,
                       "subject_id": subject["id"], "resource_id": resource["id"], "permission": permission})
        return True

    sod_resources = {perm: resource_by_native[f"finance-api:{perm}"] for perm in SOD_PERMISSIONS}
    for perm in SOD_PERMISSIONS:
        grant("group", sod_groups[perm], sod_resources[perm], "execute")
    staff_groups = {d: next(gr for gr in groups if gr["name"] == f"grp-{key}-staff") for key, d in dept_ids.items()}
    # Every enabled directory account is in its department's staff group.
    for p in people:
        acc = directory_accounts[p["employee_number"]]
        if acc["enabled"]:
            member(acc, staff_groups[p["department_id"]])
    # Finance staff are split between creators and approvers; the seeded conflicts are in both.
    finance_active = [p for p in active_by_dept[dept_ids["finance"]] if p["employee_number"] not in heads]
    sod_conflicts = Rng(seed, "sod").sample(finance_active, k)
    conflict_numbers = {p["employee_number"] for p in sod_conflicts}
    for idx, p in enumerate(finance_active):
        acc = directory_accounts[p["employee_number"]]
        if p["employee_number"] in conflict_numbers:
            member(acc, sod_groups[SOD_PERMISSIONS[0]])
            member(acc, sod_groups[SOD_PERMISSIONS[1]])
        else:
            member(acc, sod_groups[SOD_PERMISSIONS[idx % 2]])
    # Every other group grants at least one resource.
    plain_resources = [res for res in resources if res["id"] not in {r["id"] for r in sod_resources.values()}]
    for gr in groups:
        if gr not in sod_groups.values():
            grant("group", gr, Rng(seed, f"group-grant/{gr['id']}").choice(plain_resources))
    if len(memberships) + len(grants) > config.relationships:
        raise ConfigurationError(f"relationships must be at least {len(memberships) + len(grants)} for these sizes")
    # Random fill up to the requested total. SoD groups and SoD permissions are excluded, so the
    # only separation-of-duties conflicts are the seeded ones (the ground truth stays exact).
    fill = Rng(seed, "fill")
    enabled_user_accounts = [a for a in accounts if a["enabled"] and a["account_type"] == "user"]
    service_accounts = [a for a in accounts if a["account_type"] == "service"]
    plain_groups = [gr for gr in groups if gr not in sod_groups.values()]
    attempts = 0
    while len(memberships) + len(grants) < config.relationships:
        attempts += 1
        if attempts > 50 * config.relationships:
            raise ConfigurationError("could not place the requested relationships; lower 'relationships'")
        roll = fill.below(10)
        if roll < 4:
            member(fill.choice(enabled_user_accounts), fill.choice(plain_groups))
        elif roll < 7:
            grant("group", fill.choice(plain_groups), fill.choice(plain_resources), fill.choice(["read", "write", "use"]))
        elif roll < 9:
            grant("account", fill.choice(service_accounts), fill.choice(plain_resources), fill.choice(["read", "write", "use"]))
        else:
            grant("account", fill.choice(enabled_user_accounts), fill.choice(plain_resources), fill.choice(["read", "use"]))

    # --- Assemble -------------------------------------------------------------------------------
    metadata = {
        "generator": "identivyr-synthetic-org",
        "generator_version": GENERATOR_VERSION,
        "seed": seed,
        "profile": config.profile,
        "sizes": config.sizes(),
        "size_overrides": dict(config.overrides),
        "reference_date": config.reference_date,
        "fictional": True,
        "notice": "Entirely fictional, generated data. No real person, organization, credential or secret. "
                  "Source-system fixtures, not a unified identity model.",
    }
    organization = {
        "schema": SCHEMA,
        "metadata": metadata,
        "organization": {"name": ORGANIZATION_NAME, "domain": DOMAIN, "departments": departments},
        "source_systems": [{"id": systems[key], "key": key, "name": name, "kind": kind, "authoritative_for": auth,
                            "owner_department_id": dept_ids[dkey]} for key, name, kind, auth, dkey in SOURCE_SYSTEMS],
        "hr_records": people,
        "accounts": accounts,
        "groups": groups,
        "non_human_identities": nhis,
        "resources": resources,
        "memberships": memberships,
        "grants": grants,
    }
    by_id = lambda items: sorted(item["id"] for item in items)  # noqa: E731
    scenarios = [
        {"kind": "terminated-employee-active-account", "description": "HR status terminated, directory account still enabled",
         "entity_ids": by_id([directory_accounts[p["employee_number"]] for p in terminated_with_access])},
        {"kind": "orphan-account", "description": "Enabled account without any owner in HR or the NHI inventory",
         "entity_ids": by_id(orphans)},
        {"kind": "dormant-account", "description": f"Enabled human account without login for more than {DORMANT_DAYS} days",
         "entity_ids": by_id([directory_accounts[n] for n in dormant_targets])},
        {"kind": "nhi-without-owner", "description": "Non-human identity without a declared owner",
         "entity_ids": by_id([n for n in nhis if n["owner_employee_number"] is None])},
        {"kind": "nhi-owner-terminated", "description": "Non-human identity owned by a terminated employee",
         "entity_ids": by_id([n for n in nhis if n["owner_employee_number"] in {p["employee_number"] for p in nhi_owner_leavers}])},
        {"kind": "stale-nhi-credential", "description": f"NHI credential not rotated within {ROTATION_DAYS} days",
         "entity_ids": sorted(sid("nhi", o) for o in stale)},
        {"kind": "sod-conflict", "description": f"Human holds both {SOD_PERMISSIONS[0]} and {SOD_PERMISSIONS[1]} on the Finance API",
         "entity_ids": sorted(p["id"] for p in sod_conflicts)},
    ]
    ground_truth = {
        "schema": GROUND_TRUTH_SCHEMA,
        "metadata": {key: metadata[key] for key in ("generator", "generator_version", "seed", "profile", "sizes", "reference_date")},
        "usage": "Evaluation only. Never an input to discovery, correlation or risk analysis.",
        "policies": {"dormant_after_days": DORMANT_DAYS, "rotation_days": ROTATION_DAYS,
                     "sod_rules": [{"id": "sod-payments", "system_id": systems["finance-api"],
                                    "conflicting_permissions": list(SOD_PERMISSIONS)}]},
        "account_owners": owners,
        "scenarios": scenarios,
        "terminated_without_access": sorted(p["id"] for p in other_leavers),
    }
    return organization, ground_truth


# --- Serialization, manifest and validation ------------------------------------------------------

def canonical_bytes(document: dict) -> bytes:
    return (json.dumps(document, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n").encode("utf-8")


def write(config: Config, output: Path, force: bool = False) -> dict:
    """Writes organization.json, ground-truth.json and manifest.json; returns the manifest."""
    output = Path(output)
    if output.exists() and any(output.iterdir()):
        if not (output / "manifest.json").is_file():
            raise ConfigurationError(f"{output} is not empty and holds no generated dataset; refusing to write there")
        if not force:
            raise ConfigurationError(f"{output} already holds a dataset; pass --force to replace it")
    output.mkdir(parents=True, exist_ok=True)
    organization, ground_truth = generate(config)
    files = {"organization.json": canonical_bytes(organization), "ground-truth.json": canonical_bytes(ground_truth)}
    for name, data in files.items():
        (output / name).write_bytes(data)
    manifest = {
        "schema": MANIFEST_SCHEMA,
        "dataset_id": hashlib.sha256(b"".join(hashlib.sha256(files[n]).digest() for n in sorted(files))).hexdigest(),
        "metadata": organization["metadata"],
        "files": {name: {"sha256": hashlib.sha256(data).hexdigest(), "bytes": len(data), "schema": doc["schema"]}
                  for (name, data), doc in zip(files.items(), (organization, ground_truth))},
        "counts": {key: len(organization[key]) for key in
                   ("hr_records", "accounts", "groups", "non_human_identities", "resources", "memberships", "grants")},
    }
    (output / "manifest.json").write_bytes(canonical_bytes(manifest))
    return manifest


def check_integrity(organization: dict, ground_truth: dict) -> list[str]:
    """Referential integrity and internal consistency. Returns a list of problems (empty if valid)."""
    problems = []
    if organization.get("schema") != SCHEMA:
        problems.append(f"organization schema is {organization.get('schema')!r}, expected {SCHEMA}")
    if ground_truth.get("schema") != GROUND_TRUTH_SCHEMA:
        problems.append(f"ground truth schema is {ground_truth.get('schema')!r}, expected {GROUND_TRUTH_SCHEMA}")
    if problems:
        return problems
    ids = {}
    for section in ("source_systems", "hr_records", "accounts", "groups", "non_human_identities", "resources",
                    "memberships", "grants"):
        for item in organization[section]:
            if item["id"] in ids:
                problems.append(f"duplicate id {item['id']} in {section} and {ids[item['id']]}")
            ids[item["id"]] = section
    for d in organization["organization"]["departments"]:
        ids[d["id"]] = "departments"

    def ref(value, section, where):
        if value is not None and ids.get(value) != section:
            problems.append(f"{where}: {value} is not a {section} id")

    numbers = {p["employee_number"] for p in organization["hr_records"]}
    for d in organization["organization"]["departments"]:
        if d["head_employee_number"] not in numbers:
            problems.append(f"department {d['key']}: unknown head")
    for p in organization["hr_records"]:
        ref(p["department_id"], "departments", f"hr record {p['employee_number']}")
        if p["manager_employee_number"] is not None and p["manager_employee_number"] not in numbers:
            problems.append(f"hr record {p['employee_number']}: unknown manager")
    for a in organization["accounts"]:
        ref(a["source_system_id"], "source_systems", f"account {a['id']}")
    for g in organization["groups"]:
        ref(g["source_system_id"], "source_systems", f"group {g['id']}")
        ref(g["department_id"], "departments", f"group {g['id']}")
    for n in organization["non_human_identities"]:
        ref(n["account_id"], "accounts", f"nhi {n['id']}")
        ref(n["source_system_id"], "source_systems", f"nhi {n['id']}")
        ref(n["custodian_department_id"], "departments", f"nhi {n['id']}")
        if n["owner_employee_number"] is not None and n["owner_employee_number"] not in numbers:
            problems.append(f"nhi {n['id']}: unknown owner")
    for r in organization["resources"]:
        ref(r["source_system_id"], "source_systems", f"resource {r['id']}")
        if r["owner_employee_number"] not in numbers:
            problems.append(f"resource {r['id']}: unknown owner")
    for m in organization["memberships"]:
        ref(m["account_id"], "accounts", f"membership {m['id']}")
        ref(m["group_id"], "groups", f"membership {m['id']}")
    for g in organization["grants"]:
        ref(g["subject_id"], "accounts" if g["subject_type"] == "account" else "groups", f"grant {g['id']}")
        ref(g["resource_id"], "resources", f"grant {g['id']}")
    owned = {o["account_id"] for o in ground_truth["account_owners"]}
    if owned != {a["id"] for a in organization["accounts"]}:
        problems.append("ground truth does not name an owner entry for every account")
    for o in ground_truth["account_owners"]:
        owner = o["owner"]
        if owner is not None:
            ref(owner.get("hr_record_id") or owner.get("nhi_id"), "hr_records" if owner["kind"] == "human" else "non_human_identities",
                f"owner of {o['account_id']}")
    for s in ground_truth["scenarios"]:
        if not s["entity_ids"]:
            problems.append(f"scenario {s['kind']} has no instance")
        for entity in s["entity_ids"]:
            if entity not in ids:
                problems.append(f"scenario {s['kind']}: unknown entity {entity}")
    sizes = organization["metadata"]["sizes"]
    actual = {"humans": len(organization["hr_records"]), "nhi": len(organization["non_human_identities"]),
              "accounts": len(organization["accounts"]), "resources": len(organization["resources"]),
              "groups": len(organization["groups"]),
              "relationships": len(organization["memberships"]) + len(organization["grants"])}
    for key, value in actual.items():
        if sizes[key] != value:
            problems.append(f"{key}: configured {sizes[key]}, generated {value}")
    return problems


def validate_directory(directory: Path) -> list[str]:
    """Checks the manifest hashes and the integrity of a generated dataset."""
    directory = Path(directory)
    try:
        manifest = json.loads((directory / "manifest.json").read_bytes())
    except (OSError, ValueError) as e:
        return [f"manifest unreadable: {e}"]
    if manifest.get("schema") != MANIFEST_SCHEMA:
        return [f"manifest schema is {manifest.get('schema')!r}, expected {MANIFEST_SCHEMA}"]
    problems, documents = [], {}
    for name, entry in manifest["files"].items():
        try:
            data = (directory / name).read_bytes()
        except OSError as e:
            problems.append(f"{name}: {e}")
            continue
        if hashlib.sha256(data).hexdigest() != entry["sha256"]:
            problems.append(f"{name}: SHA-256 differs from the manifest")
        documents[name] = json.loads(data)
    if problems:
        return problems
    return check_integrity(documents["organization.json"], documents["ground-truth.json"])


def config_from_metadata(metadata: dict) -> Config:
    """Rebuilds the configuration that produced a dataset (used to show reproducibility)."""
    return Config.of(metadata["profile"], metadata["seed"], metadata["reference_date"], **metadata["size_overrides"])


# --- HR source export (M1.1) ---------------------------------------------------------------------

HR_FILES = ("org_units.csv", "employees.csv")
ORG_UNIT_COLUMNS = ("org_unit_id", "name", "parent_org_unit_id", "head_employee_number")
EMPLOYEE_COLUMNS = ("employee_number", "display_name", "org_unit_id", "title", "manager_employee_number",
                    "employment_status", "hire_date", "termination_date")


def hr_org_unit_id(department_key: str) -> str:
    """The HR system's own code for an organizational unit (not the generator's internal id)."""
    return "ORG-" + department_key.upper()


def hr_tables(organization: dict) -> dict[str, list[tuple]]:
    """The HR source system as two tables, from organization.json only (never the ground truth).

    Minimal attributes: no e-mail, given or family name, and none of the generator's internal ids.
    Sorted by native id, so the export is deterministic.
    """
    departments = {d["id"]: d for d in organization["organization"]["departments"]}
    units = sorted((hr_org_unit_id(d["key"]), d["name"], "", d["head_employee_number"]) for d in departments.values())
    employees = sorted(
        (p["employee_number"], p["display_name"], hr_org_unit_id(departments[p["department_id"]]["key"]), p["title"],
         p["manager_employee_number"] or "", p["employment_status"], p["hire_date"], p["termination_date"] or "")
        for p in organization["hr_records"])
    return {"org_units.csv": [ORG_UNIT_COLUMNS, *units], "employees.csv": [EMPLOYEE_COLUMNS, *employees]}


def csv_bytes(rows: list[tuple]) -> bytes:
    """RFC 4180 CSV, UTF-8, LF line endings, minimal quoting."""
    import csv
    import io
    out = io.StringIO()
    writer = csv.writer(out, lineterminator="\n")
    writer.writerows(rows)
    return out.getvalue().encode("utf-8")


def export_hr(dataset: Path, output: Path, force: bool = False) -> dict[str, str]:
    """Writes the HR source export of a validated dataset; returns each file's SHA-256.

    The files are made read-only: the HR connector only ever reads them.
    """
    dataset, output = Path(dataset), Path(output)
    problems = validate_directory(dataset)
    if problems:
        raise ConfigurationError(f"{dataset} is not a valid dataset ({len(problems)} problem(s))")
    if output.exists() and any(output.iterdir()):
        present = {p.name for p in output.iterdir()}
        if not present <= set(HR_FILES):
            raise ConfigurationError(f"{output} holds files that are not an HR export; refusing to write there")
        if not force:
            raise ConfigurationError(f"{output} already holds an HR export; pass --force to replace it")
    organization = json.loads((dataset / "organization.json").read_bytes())
    output.mkdir(parents=True, exist_ok=True)
    digests = {}
    for name, rows in hr_tables(organization).items():
        target = output / name
        data = csv_bytes(rows)
        if target.exists():
            target.chmod(0o644)
        target.write_bytes(data)
        target.chmod(0o444)
        digests[name] = hashlib.sha256(data).hexdigest()
    return digests
