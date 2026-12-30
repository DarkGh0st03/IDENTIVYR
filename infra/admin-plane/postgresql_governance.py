#!/usr/bin/env python3
"""Rule G02 on the login roles of the PostgreSQL lab target, compared with the server itself (ADR-051 §15).

  postgresql_governance.py declare OUTPUT SOURCE [--personal ROLE]... [--person ROLE=EMPLOYEE]... [--owner ROLE=EMPLOYEE]...
  postgresql_governance.py check ROLES STATE LABEL [--personal ROLE]... [--person ROLE=EMPLOYEE]... [--owner ROLE=EMPLOYEE]...
                                 [--left EMPLOYEE]... [--hr EMPLOYEES --hr-before EMPLOYEES] [--hr-incomplete]
                                 [--change ROLE=CHANGE]... --run RUN
  postgresql_governance.py hr EMPLOYEES EMPLOYEE active|terminated|deleted|unreadable

ROLES is what ``postgresql-lab.sh login-roles`` read from the server: identifier, login, name, separated by tabs. STATE is
the lab's dump of the platform: the findings about PostgreSQL roles, the evaluation and its controls. The expected answer
is computed here from the server and the declarations, not by the product: a role that can log in is a finding unless it is
declared a person's, or has an owner who did not leave. ``--person`` declares whose a role is (point 21): it is a finding if
that person left or is not in EMPLOYEES, the file that the discovery of HR read; ``--hr-before`` is that file as it was at the
first discovery. With ``--hr-incomplete`` that file was not read whole: nothing may be said of those roles. ``--change`` names what must have become of a role's finding, and
``--run`` the discovery that every answer must rest on. ``hr`` changes one employee of the file, as HR would. Exit status 0 only if there is no difference.
"""

import argparse
import csv
import json
import sys
from pathlib import Path


def pairs(values):
    return dict(v.rsplit("=", 1) for v in values)


def declare(args):
    owners = [{"source": args.source, "type": "pg.role", "namespace": "", "name": role, "owner": employee}
              for role, employee in sorted(pairs(args.owner).items())]
    document = {"schema": "identivyr.governance-declarations/v1", "id": "postgresql-lab", "version": 1, "people": "hr",
                "directories": [], "clusters": [], "databaseServers": [{"source": args.source, "personalRoles":
                    [*args.personal, *({"name": role, "person": employee} for role, employee in sorted(pairs(args.person).items()))]}],
                "nonHumanOwners": owners, "roleBindings": [], "privilegedGroups": [], "exceptions": []}
    args.output.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")
    return []


def employees(path):
    with path.open(encoding="utf-8", newline="") as f:
        return {row["employee_number"]: row["employment_status"] for row in csv.DictReader(f)}


def people(args):
    """What is wrong with each role that is declared to be somebody's, from the files of HR."""
    if not args.person:
        return {}
    now, before = employees(args.hr), employees(args.hr_before)
    out = {}
    for role, employee in pairs(args.person).items():
        if employee not in now:
            out[role] = "PERSON_NO_LONGER_IN_HR" if employee in before else "UNKNOWN_PERSON"
        elif now[employee] == "terminated":
            out[role] = "PERSON_TERMINATED"
    return out


def hr(args):
    with args.employees.open(encoding="utf-8", newline="") as f:
        reader = csv.DictReader(f)
        header, rows = reader.fieldnames, list(reader)
    row = next((r for r in rows if r["employee_number"] == args.employee), None)
    if args.what == "deleted":
        rows.remove(row)
    elif args.what == "unreadable":
        row["employment_status"] = "not-a-status"
    else:
        row["employment_status"], row["termination_date"] = args.what, "2026-01-31" if args.what == "terminated" else ""
    with args.employees.open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, header, lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)
    return []


def check(args):
    roles = {}
    for line in args.roles.read_text(encoding="utf-8").splitlines():
        oid, login, name = line.split("\t")
        roles[name] = (oid, login == "t")
    state = json.loads(args.state.read_text(encoding="utf-8"))
    owners, changes, persons = pairs(args.owner), pairs(args.change), pairs(args.person)
    wrong = {} if args.hr_incomplete else people(args)
    problems = [f"{n}: not a role of the server" for n in sorted({*args.personal, *persons, *owners, *changes} - set(roles))]
    answered = {*args.personal, *(set(persons) - set(wrong)), *(role for role, employee in owners.items() if employee not in args.left)}
    expected = {oid: name for name, (oid, login) in roles.items() if login and name not in answered}
    last = state["sequence"]
    findings = {f["object"]: f for f in state["findings"]}
    names = {oid: name for name, (oid, _) in roles.items()}
    # Without a whole reading of HR a finding about a person's role may stay open, and must say that it cannot be verified.
    unverifiable = {oid for oid, f in findings.items() if args.hr_incomplete and names.get(oid) in persons and f["change"] == "NOT_VERIFIABLE"}
    shown = {oid for oid, f in findings.items() if f["open"]} - unverifiable
    problems += [f"false positive: {names.get(oid, oid)}" for oid in sorted(shown - set(expected))]
    problems += [f"missed: {expected[oid]}" for oid in sorted(set(expected) - shown)]
    for oid in sorted(shown & set(expected)):
        f = findings[oid]
        problem = wrong.get(expected[oid]) or ("OWNER_TERMINATED" if expected[oid] in owners else "NOT_DECLARED")
        if f["sequence"] != last or f["problem"] != problem:
            problems.append(f"{expected[oid]}: {f['problem']} in evaluation {f['sequence']}, not {problem} in {last}")
        severity = "HIGH" if problem in ("PERSON_TERMINATED", "PERSON_NO_LONGER_IN_HR") else "MEDIUM"  # the lab deletes only who left
        if f["severity"] != severity or f["person"] != (persons[expected[oid]] if expected[oid] in wrong else None):
            problems.append(f"{expected[oid]}: {f['severity']} about {f['person']}, not {severity}")
    for name, change in sorted(changes.items()):
        f = findings.get(roles.get(name, ("",))[0], {"change": "never found"})
        if f["change"] != change or f["sequence"] != last:
            problems.append(f"{name}: {f['change']}, not {change} in evaluation {last}")
    problems += [f"{names.get(oid, oid)}: rests on run {f['run']}, not {args.run}" for oid, f in sorted(findings.items())
                 if f["sequence"] == last and f["run"] != args.run and oid not in unverifiable]
    if state["controls"] != [{"rule": "G02", "source": state["source"], "evaluable": not (args.hr_incomplete and persons)}]:
        problems.append(f"controls of the server: {state['controls']}")
    judged = sum(a["count"] for a in state["assessments"])
    if judged != len(roles):
        problems.append(f"{judged} roles were judged, not {len(roles)}")
    print(f"{args.label}: evaluation {last}, {len(roles)} roles on the server, {len(shown)} open finding(s) ({len(expected)} expected)")
    return problems


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(required=True)
    d = commands.add_parser("declare")
    d.add_argument("output", type=Path)
    d.add_argument("source")
    d.set_defaults(run_command=declare)
    c = commands.add_parser("check")
    c.add_argument("roles", type=Path)
    c.add_argument("state", type=Path)
    c.add_argument("label")
    c.add_argument("--left", action="append", default=[])
    c.add_argument("--change", action="append", default=[])
    c.add_argument("--run", required=True)
    c.set_defaults(run_command=check)
    c.add_argument("--hr", type=Path)
    c.add_argument("--hr-before", type=Path)
    c.add_argument("--hr-incomplete", action="store_true")
    h = commands.add_parser("hr")
    h.add_argument("employees", type=Path)
    h.add_argument("employee")
    h.add_argument("what", choices=["active", "terminated", "deleted", "unreadable"])
    h.set_defaults(run_command=hr)
    for p in (d, c):
        p.add_argument("--personal", action="append", default=[])
        p.add_argument("--person", action="append", default=[])
        p.add_argument("--owner", action="append", default=[])
    args = parser.parse_args()
    problems = args.run_command(args)
    for problem in problems:
        print(f"DIFFERENCE {problem}")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
