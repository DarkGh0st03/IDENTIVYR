#!/usr/bin/env python3
"""Compares the lists of the API with the commands, on the evidence of real systems: the register of owners (UIR-003) with
owners-report, and the credentials (UIR-004) with credentials-report.

  reports_api.py CORE_PORT OWNERS CREDENTIALS SECRETS LOG [--standing WORD]... -- COMMAND...

OWNERS and CREDENTIALS are the two reports in JSON, written after the last evaluation and with no discovery since. SECRETS is a
directory: no value of a file in it may be in an answer or in LOG, the log of the core that COMMAND starts (governance_api.py).
WORD is what the register has to say of its own age; without one, "current". Exit status 0 only if there is no difference;
2 if the core did not start, with the end of its log.
"""

import argparse
import json
import re
import sys
from collections import Counter
from pathlib import Path

import governance_api

OWNERS = "api/v1/admin/governance/non-human-identities"
CREDENTIALS = "api/v1/admin/access/credentials"


def renamed(value):
    """As an API writes names: by rule, and not with the table of the product."""
    if isinstance(value, list):
        return [renamed(v) for v in value]
    if isinstance(value, dict):
        return {re.sub("_([a-z])", lambda m: m[1].upper(), k): renamed(v) for k, v in value.items()}
    return value


def secret_values(directory: Path) -> list:
    """The lines of every file that are long enough not to be in a text by chance; keys and certificates line by line."""
    lines = {line.strip() for f in directory.rglob("*") if f.is_file() for line in f.read_text(encoding="latin-1").splitlines()}
    return sorted(line for line in lines if len(line) >= 16 and not line.startswith("-----"))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("core", type=int)
    for name in ("owners", "credentials", "secrets", "log"):
        parser.add_argument(name, type=Path)
    parser.add_argument("--standing", action="append")
    split = sys.argv.index("--")
    args = parser.parse_args(sys.argv[1:split])
    owners, credentials = (renamed(json.loads(p.read_text(encoding="utf-8"))) for p in (args.owners, args.credentials))
    problems, answers = [], []

    def compare(what, got, expected):
        if got != expected:
            problems.append(f"{what}: {json.dumps(got)[:300]} is not {json.dumps(expected)[:300]}")

    def check(get) -> int:
        def walk(path, field, limit):
            entries, cursor, first = [], None, None
            while True:
                page = get(f"{path}{'&' if '?' in path else '?'}limit={limit}" + (f"&cursor={cursor}" if cursor else ""))
                answers.append(json.dumps(page, ensure_ascii=False))
                entries += page.pop(field)
                cursor = page.pop("next")
                first = first or page
                compare(f"a later page of {path}", page, first)
                if not cursor:
                    return first, entries

        page, identities = walk(OWNERS, "identities", 7)
        compare("identities", identities, owners["identities"])
        for field in ("sources", "sourcesNotDeclared", "counts"):
            compare(field, page["register"][field], owners[field])
        compare("declarations", page["register"]["declarations"]["digest"], owners["declarations"]["digest"])
        compare("standing", page["register"]["standing"], args.standing or ["current"])
        compare("declarations without an identity", {(d["source"], d["reason"]): d["count"] for d in page["register"]["declarationsWithoutIdentity"]},
                dict(Counter((d["source"], d["reason"]) for d in owners["declarationsWithoutIdentity"])))
        _, declared = walk(OWNERS + "?owner=declared", "identities", 200)
        compare("identities with somebody declared", declared, [i for i in identities if i["declaredOwner"] or i["declaredPerson"]])

        page, entries = walk(CREDENTIALS, "entries", 7)
        compare("credentials", entries, credentials["credentials"])
        compare("sources of the credentials", page["sources"], credentials["sources"])
        _, objects = walk(CREDENTIALS + "?list=missing", "entries", 7)
        compare("not read", page["missing"]["sources"] + objects,
                sorted(credentials["missing"], key=lambda m: m["about"] not in (None, m["source"])))
        print(f"API: {len(identities)} identities, {len(declared)} with somebody declared; {len(entries)} credentials of "
              f"{dict(Counter(e['source'] for e in entries))}, {len(objects)} objects not read; as the two commands")
        return 0

    status = governance_api.served(args.core, args.log, sys.argv[split + 1:], check)
    log = args.log.read_text(encoding="utf-8", errors="replace")
    secrets = secret_values(args.secrets)
    if status and not answers:
        leaked = sum(1 for s in secrets if s in log)
        print(f"{leaked} secret values are in the log of the core, not shown here: {args.log}" if leaked else "\n".join(log.splitlines()[-15:]))
        return 2
    text = "\n".join(answers) + log
    leaked = sum(1 for s in secrets if s in text)
    found = sum(1 for s in secrets if s in text + "\n".join(secrets[:1]))
    if leaked or found != leaked + 1:
        problems.append(f"{leaked} of {len(secrets)} secret values are in an answer or in the log of the core, or the search does not work")
    print(f"none of {len(secrets)} secret values of the lab in {len(answers)} answers and in the log" if not leaked else "")
    for problem in problems:
        print(f"DIFFERENCE {problem}")
    return 1 if status or problems or not answers else 0


if __name__ == "__main__":
    sys.exit(main())
