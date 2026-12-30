#!/usr/bin/env python3
"""Whether an upgrade of the lab lost or changed anything, and what an interrupted migration leaves.

  upgrade_check.py snapshot FILE [--like EARLIER] [-- COMMAND...]
                        writes what the three databases hold and, if COMMAND starts a core, what its API answers.
                        --like: only the tables and the columns that EARLIER has, so that the two can be compared
  upgrade_check.py compare BEFORE AFTER
                        exit status 0 only if AFTER has every row, column, answer and field of BEFORE, with the same values
  upgrade_check.py interrupt
                        needs a database of the core with a migration still to apply: kills `migrate`, and then the server
                        of the database, in the middle of it. Both must leave the schema and the rows that were there

It works on the lab of the directory it is in, or of the one that IDV_LAB_DIRECTORY names (infra/admin-plane of another
checkout: an older version does not have this file). IDV_LAB_PROJECT as for admin-plane.sh. No program of the platform may be
running, and COMMAND's environment is this one's. The API is read as governance_api.py does: with a stand-in for Keycloak,
and every call adds an event to the ledger. So without --like the API is read first, and with it the databases.
"""

import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path
from urllib.parse import quote, urlencode

LAB = Path(os.environ.get("IDV_LAB_DIRECTORY") or Path(__file__).resolve().parent).resolve()
sys.path.insert(0, str(LAB))
import governance_api
import maintenance
from maintenance import DATABASES, Failure

API = "api/v1/admin/"
# What an answer says of the moment in which it is given, and not of what is stored.
OF_THE_MOMENT = {"age", "ageSeconds", "freshness", "generatedAt", "evaluatedAt", "readAt", "verifiedAt", "durationMillis", "evaluationContextDigest"}


# --- The databases ------------------------------------------------------------------------------------------------


def columns(db):
    found = {}
    for table, column in db.lines("SELECT c.relname, a.attname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
                                  f"JOIN pg_attribute a ON a.attrelid = c.oid WHERE n.nspname = '{db.schema}' AND c.relkind IN ('r', 'p') "
                                  "AND NOT c.relispartition AND a.attnum > 0 AND NOT a.attisdropped ORDER BY 1, a.attnum"):
        found.setdefault(table, []).append(column)
    return found


def rows(db, tables):
    """Of each table, its rows and a sum of their hashes that does not depend on their order."""
    row = {table: ", ".join(f'"{c}"' for c in names) for table, names in tables.items()}
    union = " UNION ALL ".join(f"SELECT '{table}', count(*), coalesce(sum(hashtextextended(ROW({names})::text, 0)), 0) FROM {db.schema}.\"{table}\""
                               for table, names in row.items())
    return {table: {"rows": int(count), "hash": digest}
            for table, count, digest in db.lines(f"BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY; {maintenance.SETTINGS} {union}; COMMIT;")}


def database(db, like=None):
    present = columns(db)
    if not present:
        return None
    wanted = like["columns"] if like else {t: c for t, c in present.items() if t != db.history}
    lost = [f"{t}.{c}" for t, names in wanted.items() for c in names if c not in present.get(t, [])]
    if lost:
        raise Failure(f"{db.service} no longer has {', '.join(lost)}")
    return {"columns": wanted, "tables": rows(db, wanted),
            "migrations": db.lines(f"SELECT version, checksum, success FROM {db.schema}.{db.history} WHERE version IS NOT NULL ORDER BY installed_rank"),
            "ledger": db.lines(f"SELECT last_sequence, encode(last_hash, 'hex') FROM {db.schema}.ledger_head")[0] if db.ledger else None}


# --- The API ------------------------------------------------------------------------------------------------------


def answers(get):
    """Everything that the administrator can read about findings, corrections, sources, identities and the ledger."""
    found = {}

    def pages(name, path, items, **parameters):
        got, cursor = [], None
        while True:
            page = get(f"{API}{path}?" + urlencode({**parameters, **({"cursor": cursor} if cursor else {})}))
            got += page[items]
            cursor = page["next"]
            if not cursor:
                found[name] = got
                return got

    for f in pages("findings", "governance/findings", "findings", state="all", limit=100):
        found[f"finding {f['id']}"] = get(f"{API}governance/findings/{quote(f['id'])}")
    for e in pages("evaluations", "governance/evaluations", "evaluations"):
        found[f"evaluation {e['sequence']}"] = get(f"{API}governance/evaluations/{e['sequence']}")
    pages("changes", "governance/changes", "changes")
    found["remediations"] = get(f"{API}remediations")["remediations"]
    for r in found["remediations"]:
        found[f"remediation {r['operation']}"] = get(f"{API}remediations/{r['operation']}")
    found["sources"] = get(f"{API}projection/sources")
    found["identities"] = get(f"{API}identity/inventory")
    found["ledger"] = {"status": get(f"{API}ledger/verification")["status"]}
    return found


def ask(command):
    """governance_api starts the core, signs in at its stand-in and hands over a function that reads."""
    found = {}

    def read(get, _state, _output):
        found.update(answers(get))
        return 0

    governance_api.check = read
    port, work = os.environ.get("IDENTIVYR_CORE_PORT", "18080"), maintenance.REPOSITORY / ".lab-data"
    nothing = work / "upgrade-check.json"
    nothing.write_text("{}", encoding="utf-8")
    sys.argv = ["governance_api.py", port, str(nothing), str(work / "upgrade-check"), "--", *command]
    if governance_api.main() or not found:
        raise Failure(f"the API could not be read: {work / 'upgrade-check.log'}")
    return found


# --- The comparison -----------------------------------------------------------------------------------------------


def differences(before, after, where, new):
    """What AFTER does not say, or says otherwise. A field that only AFTER has goes to new."""
    if isinstance(before, dict) and isinstance(after, dict):
        new.update(f"{where.split(' ')[0]}: {k}" for k in after.keys() - before.keys())
        for key, value in before.items():
            if key in OF_THE_MOMENT:
                continue
            if key not in after:
                yield f"{where}.{key} is missing"
            else:
                yield from differences(value, after[key], f"{where}.{key}", new)
    elif isinstance(before, list) and isinstance(after, list) and len(before) == len(after):
        for number, (one, other) in enumerate(zip(before, after)):
            yield from differences(one, other, f"{where}[{number}]", new)
    elif before != after:
        yield f"{where}: {json.dumps(before)[:200]} became {json.dumps(after)[:200]}"


def compare(before, after):
    problems, new = [], set()
    for name, one in before["databases"].items():
        other = after["databases"].get(name)
        if one is None or other is None:
            problems += [f"{name}: a database without tables"] if one != other else []
            continue
        if other["columns"] != one["columns"]:
            problems.append(f"{name}: AFTER was not taken with --like BEFORE")
        changed = [f"{name}.{t}: {c['rows']} rows became {other['tables'].get(t, {}).get('rows')}, or their content changed"
                   for t, c in one["tables"].items() if other["tables"].get(t) != c]
        applied = other["migrations"][len(one["migrations"]):]
        if other["migrations"][:len(one["migrations"])] != one["migrations"] or other["ledger"] != one["ledger"]:
            changed.append(f"{name}: the history of the schema or the end of the ledger is another")
        problems += changed
        print(f"{name}: {len(one['tables'])} tables, {sum(t['rows'] for t in one['tables'].values())} rows, "
              f"{'DIFFERENT' if changed else 'identical'}; migrations applied: {', '.join('V' + m[0] for m in applied) or 'none'}")
    if "api" in before and "api" in after:
        found = [p for key, value in before["api"].items()
                 for p in (differences(value, after["api"][key], key, new) if key in after["api"] else [f"{key}: not answered any more"])]
        problems += found
        print(f"API: {len(before['api'])} answers, {'DIFFERENT' if found else 'the same'}; new fields: {', '.join(sorted(new)) or 'none'}")
    for p in problems[:50]:
        print(f"DIFFERENCE {p}")
    return 1 if problems else 0


# --- The interruption ---------------------------------------------------------------------------------------------


def interrupt():
    core = DATABASES[0]
    before = database(core)
    for what in ("migrate", "the server of the database"):
        tables = ", ".join(f'{core.schema}."{t}"' for t in before["columns"])
        # Whoever reads a table keeps every change of its structure waiting: the migration stops there for as long as wanted.
        reader = subprocess.Popen(core.command("psql", "--no-psqlrc", "-qtAX", "-v", "ON_ERROR_STOP=1", "-d", core.database),
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        reader.stdin.write(f"BEGIN; LOCK TABLE {tables} IN ACCESS SHARE MODE; SELECT 'reading';\n")
        reader.stdin.flush()
        if reader.stdout.readline().strip() != "reading":
            raise Failure("the tables could not be held")
        migration = subprocess.Popen([str(LAB / "admin-plane.sh"), "migrate"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, start_new_session=True)
        try:
            for _ in range(240):
                if core.psql("SELECT count(*) FROM pg_stat_activity WHERE usename = 'identivyr_migrator' AND wait_event_type = 'Lock'") != "0":
                    break
                if migration.poll() is not None:
                    raise Failure("the migration ended: there was nothing to apply, or nothing that waits for a reader")
                time.sleep(0.25)
            else:
                raise Failure("the migration never waited for the reader")
            if what == "migrate":
                os.killpg(migration.pid, signal.SIGKILL)
            else:
                subprocess.run(["docker", "compose", "--project-name", maintenance.PROJECT, "--project-directory", str(LAB), "-f", str(LAB / "compose.yaml"),
                                "kill", core.service], check=True, capture_output=True)
            migration.communicate(timeout=120)
            if migration.returncode == 0:
                raise Failure("migrate says that it succeeded")
        finally:
            if migration.poll() is None:
                os.killpg(migration.pid, signal.SIGKILL)
            reader.kill()
            reader.wait()
        if what != "migrate":
            subprocess.run([str(LAB / "admin-plane.sh"), "up"], check=True, capture_output=True)
        if database(core) != before:
            raise Failure(f"killing {what} changed the database")
        print(f"ok   {what} killed in the middle of the migration: still V{before['migrations'][-1][0]}, with every row")


def main():
    arguments, command = sys.argv[1:], []
    if "--" in arguments:
        arguments, command = arguments[:arguments.index("--")], arguments[arguments.index("--") + 1:]
    like = None
    if len(arguments) == 4 and arguments[0] == "snapshot" and arguments[2] == "--like":
        like = json.loads(Path(arguments[3]).read_text(encoding="utf-8"))
        arguments = arguments[:2]
    match arguments:
        case ["snapshot", file]:
            found = {}
            if command and not like:
                found["api"] = ask(command)
            found["databases"] = {db.name: database(db, like and like["databases"][db.name]) for db in DATABASES}
            if command and like:
                found["api"] = ask(command)
            Path(file).write_text(json.dumps(found, indent=1) + "\n", encoding="utf-8")
            print(f"snapshot: {file}: " + ", ".join(f"{n} V{d['migrations'][-1][0]}" for n, d in found["databases"].items() if d)
                  + (f", {len(found['api'])} answers of the API" if command else ""))
        case ["compare", before, after]:
            return compare(*(json.loads(Path(p).read_text(encoding="utf-8")) for p in (before, after)))
        case ["interrupt"]:
            interrupt()
        case _:
            print(__doc__, file=sys.stderr)
            return 2
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (Failure, OSError, subprocess.SubprocessError) as e:
        print(f"FAIL: {e} {(getattr(e, 'stderr', b'') or b'')[-400:]}", file=sys.stderr)
        sys.exit(1)
