#!/usr/bin/env python3
"""Backup, restore and renewal of the credentials of the platform's three databases (H-1).

  maintenance.py backup DIRECTORY [--only NAME ...]
                                           one dump per database, with its counts and the end of its ledger
  maintenance.py restore BACKUP [--only NAME ...] [--executor-config FILE] [--other-version]
                                           replaces the content of the databases with the backup's, and halts the executor
  maintenance.py compare                   whether the core's ledger still holds everything that the authority was told of it
  maintenance.py rotate-passwords          new passwords for the roles of the applications and of the migrations;
                                           the old ones stop working at once, open sessions included
  maintenance.py database-tls              gives the running databases, Keycloak's included, the certificates in .secrets/database-tls
  maintenance.py create-viewed-key [--without-the-old-rows]
                                           the first key with which the ledger names what somebody looked at; bootstrap does it
  maintenance.py list-viewed-keys          the names of those keys, never the keys, and how many rows each one has in the ledger
  maintenance.py rotate-viewed-key         a new key for the rows to come; the others still search
  maintenance.py forget-viewed-key NAME --destroy
                                           nobody can find the rows of that key any longer. It cannot be undone

A backup holds personal data and evidence: it is written with permissions for its owner only, never inside the
repository, and contains no password and no key. Keep it on an encrypted disk (SR-026).
"""

import argparse
import contextlib
import datetime
import hashlib
import hmac
import json
import os
import pathlib
import re
import secrets
import shutil
import string
import subprocess
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
REPOSITORY = HERE.parents[1]
SECRETS = HERE / ".secrets"
PROJECT = os.environ.get("IDV_LAB_PROJECT", "identivyr-admin")
FORMAT = 1


class Failure(Exception):
    pass


class Database:
    def __init__(self, name, service, database, schema, clients, history, ledger, container=None):
        """With container, a database outside the lab's Compose project: a test's."""
        self.container = container
        self.name, self.service, self.database, self.schema = name, service, database, schema
        self.clients, self.history, self.ledger = clients, history, ledger

    def command(self, *command):
        if self.container:
            return ["docker", "exec", "-i", "-u", "postgres", self.container, *command]
        return ["docker", "compose", "--project-name", PROJECT, "--project-directory", str(HERE), "-f", str(HERE / "compose.yaml"),
                "exec", "-T", "-u", "postgres", self.service, *command]

    def run(self, *command, **options):
        result = subprocess.run(self.command(*command), capture_output=True, **options)
        if result.returncode:
            raise Failure(f"{self.service}: {command[0]} failed: {result.stderr.decode(errors='replace').strip()[-600:]}")
        return result.stdout

    def psql(self, sql, database=None):
        return self.run("psql", "--no-psqlrc", "-qtAX", "-v", "ON_ERROR_STOP=1", "-d", database or self.database, input=sql.encode()).decode().strip()

    def lines(self, sql):
        return [line.split("|") for line in self.psql(sql).splitlines()]


DATABASES = [
    Database("core", "platform-db", "identivyr", "identivyr", "identivyr_migrator,identivyr_app", "flyway_schema_history", True),
    Database("approval", "approval-db", "approval", "approval", "approval_migrator,approval_app", "flyway_schema_history", True),
    Database("executor", "executor-db", "identivyr_executor", "executor", "executor_migrator,identivyr_executor", "flyway_schema_history", False),
]

# Not among the three: its backup is keycloak_backup.py.
KEYCLOAK = Database("keycloak", "postgres", "keycloak", "public", "keycloak", None, False)


def summary_sql(db):
    """SQL that returns one row per table, with its rows and a sum of their hashes that does not depend on their order."""
    return ("SELECT format('SELECT %L, count(*), coalesce(sum(hashtextextended(t::text, 0)), 0) FROM %I.%I t', relname, nspname, relname) "
            f"FROM pg_class c JOIN pg_namespace n ON n.oid = relnamespace WHERE nspname = '{db.schema}' AND relkind IN ('r', 'p') "
            "AND NOT relispartition ORDER BY relname")


SETTINGS = "SET timezone = 'UTC'; SET datestyle = 'ISO, YMD'; SET extra_float_digits = 1; "


def describe(db, prefix=""):
    """What the database holds. Everything is read in one snapshot."""
    return contents(db, db.psql, f"BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY; {prefix}", "COMMIT;")


def contents(db, ask, before="", after=""):
    """The same, through ask, which carries out SQL and returns what psql printed."""
    tables = ask(summary_sql(db) + ";").splitlines()
    if not tables:
        raise Failure(f"{db.service} has no tables: run migrate first")
    union = " UNION ALL ".join(tables)
    head = (f"SELECT 'head', last_sequence, encode(last_hash, 'hex') FROM {db.schema}.ledger_head;" if db.ledger else "")
    out = ask(f"{before} {SETTINGS} {union}; {head} SELECT 'version', max(version::int), '' FROM {db.schema}.{db.history} WHERE success; {after}")
    found = {"tables": {}}
    for key, first, second in (line.split("|") for line in out.splitlines()):
        if key == "head":
            found["ledger"] = {"sequence": int(first), "hash": second}
        elif key == "version":
            found["schemaVersion"] = int(first)
        else:
            found["tables"][key] = {"rows": int(first), "hash": second}
    return found


# --- Backup -----------------------------------------------------------------------------------------------------


def backup(directory, only=()):
    target = pathlib.Path(directory).expanduser().resolve()
    if target == REPOSITORY or REPOSITORY in target.parents:
        raise Failure("a backup does not belong in the repository")
    os.umask(0o077)
    where = target / f"identivyr-{datetime.datetime.now(datetime.UTC).strftime('%Y%m%dT%H%M%SZ')}"
    where.mkdir(parents=True)
    # In the order executor, authority, core: a component that follows is then never older than the one that relies on it.
    manifest = {"format": FORMAT, "project": PROJECT, "databases": {}}
    try:
        for db in (db for db in reversed(DATABASES) if not only or db.name in only):
            manifest["databases"][db.name] = dump(db, where)
    except BaseException:
        # Without its manifest it is not a copy that can be restored.
        shutil.rmtree(where)
        raise
    (where / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"backup: {where}")
    for name, entry in manifest["databases"].items():
        rows = sum(t["rows"] for t in entry["tables"].values())
        print(f"backup: {name}: schema {entry['schemaVersion']}, {len(entry['tables'])} tables, {rows} rows{ledger_text(entry)}")
    if "core" in manifest["databases"]:
        print(f"backup: the keys that name viewed objects are not in it: copy {VIEWED_KEYS} yourself and keep it apart from this copy. "
              "Without them nobody can look for who looked at an account")
    print("backup: keep it on an encrypted disk. The end of each ledger, written down elsewhere, shows later whether a copy was cut.")


def ledger_text(entry):
    return f", ledger ends at {entry['ledger']['sequence']} {entry['ledger']['hash']}" if "ledger" in entry else ""


def dump(db, where):
    # The dump and the counts are of the same instant: this session keeps its snapshot open for both.
    holder = subprocess.Popen(db.command("psql", "--no-psqlrc", "-qtAX", "-v", "ON_ERROR_STOP=1", "-d", db.database), stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        holder.stdin.write("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY; SELECT now(), pg_export_snapshot();\n")
        holder.stdin.flush()
        taken, _, snapshot = holder.stdout.readline().strip().partition("|")
        if not snapshot:
            raise Failure(f"{db.service} cannot be read: is the lab up? One made before the Approval Authority has the core's "
                          "database only: add --only core")
        entry = {"takenAt": taken, "file": f"{db.name}.dump"}
        entry.update(describe(db, f"SET TRANSACTION SNAPSHOT '{snapshot}';"))
        path = where / entry["file"]
        with path.open("wb") as out:
            result = subprocess.run(db.command("pg_dump", "--format=custom", f"--schema={db.schema}", f"--snapshot={snapshot}", "-d", db.database),
                                    stdout=out, stderr=subprocess.PIPE)
        if result.returncode:
            raise Failure(f"pg_dump of {db.service} failed: {result.stderr.decode(errors='replace').strip()[-600:]}")
        entry["sha256"] = digest(path)
        return entry
    finally:
        holder.stdin.close()
        holder.wait()


def digest(path):
    with path.open("rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


# --- Restore ----------------------------------------------------------------------------------------------------


def schema_version(db):
    """The version of the schema that the database has now; None if it is empty."""
    if not db.psql(f"SELECT to_regclass('{db.schema}.{db.history}')"):
        return None
    return int(db.psql(f"SELECT coalesce(max(version::int), 0) FROM {db.schema}.{db.history} WHERE success"))


def halt_file(configuration):
    """The file that halts the executor, as its own configuration names it: with any other the executor would go on."""
    lines = [line for line in pathlib.Path(configuration).read_text(encoding="utf-8").splitlines() if line.strip() and line.strip()[0] not in "#!"]
    # Java accepts other ways to write a property, and the last one wins: here only one line and one way.
    if any("\\" in line for line in lines):
        raise Failure(f"{configuration} has a backslash, with which Java can read another executor.halt-file: write paths with /")
    values = [line.partition("=")[2].lstrip() for line in lines if line.partition("=")[0].strip() == "executor.halt-file"]
    if len(values) != 1 or sum("halt-file" in line for line in lines) != 1 or values[0] != values[0].rstrip() or not os.path.isabs(values[0]):
        raise Failure(f"{configuration} must have one line executor.halt-file=/absolute/path")
    halt = pathlib.Path(values[0])
    if halt.exists() and not halt.is_file():
        raise Failure(f"{halt}, named by executor.halt-file, is not a file")
    return halt


def restore(source, only, executor_config, other_version=False):
    where = pathlib.Path(source).expanduser().resolve()
    manifest = json.loads((where / "manifest.json").read_text(encoding="utf-8"))
    if manifest.get("format") != FORMAT:
        raise Failure("this backup has another format")
    chosen = [db for db in DATABASES if not only or db.name in only]
    # Everything is checked before anything is replaced.
    for db in chosen:
        entry = manifest["databases"].get(db.name)
        if entry is None:
            raise Failure(f"the backup has no database '{db.name}'")
        if digest(where / f"{db.name}.dump") != entry["sha256"]:
            raise Failure(f"{db.name}.dump is not the file that was written")
        version = schema_version(db)
        if version not in (None, entry["schemaVersion"]) and not other_version:
            raise Failure(f"{db.service} has schema {version}, the backup {entry['schemaVersion']}: to go back to that schema, and to the "
                          "programs built for it, add --other-version")
        users = ", ".join(f"'{c}'" for c in db.clients.split(","))
        sessions = db.psql(f"SELECT count(*) FROM pg_stat_activity WHERE usename IN ({users})")
        if sessions != "0":
            raise Failure(f"{db.service} is in use by {sessions} session(s): stop the application first")
    # The comparison at the end needs the authority's database: better to know now than after the core's was replaced.
    schema_version(DATABASES[1])
    if any(db.name != "core" for db in chosen):
        # What was revoked, halted or carried out after the backup is no longer known: nothing may be carried out until
        # a person has looked.
        if executor_config is None:
            raise Failure("restoring the authority or the executor needs --executor-config, the executor's configuration: it names the file that halts it")
        halt = halt_file(executor_config)
        halt.touch()
        print(f"restore: {halt} halts every executor that runs with {executor_config}")
    for db in chosen:
        put_back(db, where, manifest["databases"][db.name])
    if any(db.name == "core" for db in chosen):
        warn_of_lost_keys()
    compare()
    print("restore: now verify the ledgers and read docs/hardening.md before starting the applications")


def compare():
    """Whether the core's ledger still holds every event that the authority was told of. False if it was cut or rewritten."""
    core, approval = DATABASES[0], DATABASES[1]
    if schema_version(approval) is None:
        print("compare: the authority's database is empty: it has not been told of any event of the core")
        return True
    told = approval.lines("SELECT sequence, encode(hash, 'hex') FROM approval.core_checkpoint ORDER BY sequence")
    if not told:
        print("compare: the authority has not been told of any event of the core yet")
        return True
    held = dict(core.lines(f"SELECT sequence, encode(hash, 'hex') FROM identivyr.ledger_event WHERE sequence IN ({', '.join(sequence for sequence, _ in told)})"))
    wrong = [(sequence, "has another" if sequence in held else "does not reach") for sequence, known in told if held.get(sequence) != known]
    if not wrong:
        print(f"compare: the core's ledger holds the {len(told)} events that the authority was told of, the last is event {told[-1][0]}")
        return True
    print(f"compare: WARNING: the core's ledger {wrong[0][1]} event {wrong[0][0]}, which the authority was told of ({len(wrong)} of {len(told)} differ): "
          "events have been lost or replaced. The authority refuses the core only until its ledger is longer than before; this comparison goes on failing")
    return False


def put_back(db, where, entry):
    """All or nothing. COMMIT is sent only after the restored content was read and compared: whenever this program ends
    before that, psql finds the end of its input in an open transaction and PostgreSQL keeps what was there."""
    script = db.run("pg_restore", "--file=-", "--exit-on-error", input=(where / f"{db.name}.dump").read_bytes())
    end = b"end of the answer\n"
    committing = False
    with tempfile.TemporaryFile() as errors:
        process = subprocess.Popen(db.command("psql", "--no-psqlrc", "-qtAX", "-v", "ON_ERROR_STOP=1", "-d", db.database),
                                   stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=errors)

        def ask(sql):
            process.stdin.write(sql.encode() + b"\n\\echo " + end)
            process.stdin.flush()
            lines = []
            for line in process.stdout:
                if line == end:
                    return b"".join(lines).decode()
                lines.append(line)
            raise BrokenPipeError  # psql has stopped

        try:
            process.stdin.write(f"BEGIN;\nSET client_min_messages = warning;\n\\o /dev/null\nDROP SCHEMA IF EXISTS {db.schema} CASCADE;\n".encode()
                                + script + b"\n\\o\n")
            # The script leaves its own settings behind, search_path among them.
            found = contents(db, ask, "RESET ALL;")
            for key in ("tables", "ledger", "schemaVersion"):
                if found.get(key) != entry.get(key):
                    raise Failure(f"{db.service}: {key} after the restore differs from the backup: nothing was replaced")
            committing = True
            process.stdin.write(b"COMMIT;\n")
            process.stdin.close()
        except BrokenPipeError:
            pass  # psql stops at the first error: its exit status and what it wrote say why
        finally:
            with contextlib.suppress(BrokenPipeError):
                process.stdin.close()
            process.stdout.close()
            process.wait()
        if process.returncode or not committing:
            errors.seek(0)
            what = "the end was not confirmed, restore again" if committing else "nothing was replaced"
            raise Failure(f"{db.service}: {what}: {errors.read().decode(errors='replace').strip()[-600:]}")
    print(f"restore: {db.name}: as at {entry['takenAt']}, schema {entry['schemaVersion']}{ledger_text(entry)}")
    if db.name == "approval":
        count, until = db.lines("SELECT count(*), coalesce(max(approval_expires_at)::text, '') FROM approval.operation "
                                "WHERE state = 'APPROVED' AND approval_expires_at > now()")[0]
        halted = db.psql("SELECT halted FROM approval.control")
        print(f"restore: approvals still valid: {count}" + (f", the last until {until}: revoke them, or keep the executor halted until then"
                                                            if count != "0" else ""))
        print(f"restore: the authority's own halt is {'on' if halted == 't' else 'off'}, as it was at that time")


# --- Certificates ------------------------------------------------------------------------------------------------


def database_tls():
    for db, name in zip([*DATABASES, KEYCLOAK], ("platform", "approval", "executor", "keycloak")):
        for file, target, mode in ((f"{name}.key", "server.key", "600"), (f"{name}.pem", "server.crt", "644")):
            db.run("sh", "-c", f'umask 077 && cat > "$PGDATA/{target}.new" && chmod {mode} "$PGDATA/{target}.new"',
                   input=(SECRETS / "database-tls" / file).read_bytes())
        # A database made before TLS also learns to refuse everything else.
        db.run("sh", "-c", 'mv "$PGDATA/server.key.new" "$PGDATA/server.key" && mv "$PGDATA/server.crt.new" "$PGDATA/server.crt" '
                           '&& sed -i "s/^host  *\\(.*scram-sha-256\\)$/hostssl \\1/" "$PGDATA/pg_hba.conf"')
        db.psql("ALTER SYSTEM SET ssl_min_protocol_version = 'TLSv1.3'; ALTER SYSTEM SET ssl_cert_file = 'server.crt'; "
                "ALTER SYSTEM SET ssl_key_file = 'server.key'; ALTER SYSTEM SET ssl = on; SELECT pg_reload_conf();".replace("; ", ";\n"))
        if db.psql("SELECT count(*) FROM pg_hba_file_rules WHERE type = 'host' AND auth_method <> 'reject' OR error IS NOT NULL") != "0":
            raise Failure(f"{db.service} still accepts connections without TLS")
        print(f"database-tls: {db.service} uses its certificate from now on")


# --- Passwords ---------------------------------------------------------------------------------------------------

PASSWORDS = {"core": (("identivyr_migrator", "core-migration/identivyr_migrator_db_password"), ("identivyr_app", "core-runtime/identivyr_app_db_password")),
             "approval": (("approval_migrator", "approval-migration/approval_migrator_db_password"), ("approval_app", "approval-runtime/approval_app_db_password")),
             "executor": (("executor_migrator", "executor-migration/executor_migrator_db_password"), ("identivyr_executor", "executor-runtime/executor_db_password"))}


def rotate_passwords():
    for db in DATABASES:
        for role, file in PASSWORDS[db.name]:
            password = "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(32))
            # The file first: if this stops in between, running it again repairs both.
            (SECRETS / file).write_text(password)
            db.psql(f"ALTER ROLE {role} PASSWORD '{password}';\nSELECT count(pg_terminate_backend(pid)) FROM pg_stat_activity WHERE usename = '{role}';")
        print(f"rotate-passwords: {db.service} has new passwords; restart its application")


# --- Keys that name viewed objects -------------------------------------------------------------------------------

# As ViewedObjects of the core reads them: one for each line, the first writes and the others only search.
VIEWED_KEYS = SECRETS / "core-viewed-objects" / "viewed_object_keys"
MAX_VIEWED_KEYS = 8


def viewed_key_name(key):
    """The name that the core gives to a key, and writes in the rows."""
    return hmac.digest(bytes.fromhex(key), b"idv-viewed/1/name\n", "sha256")[:8].hex()


def viewed_keys():
    try:
        text = VIEWED_KEYS.read_text(encoding="ascii")
    except FileNotFoundError:
        raise Failure(f"{VIEWED_KEYS} is missing: run admin-plane.sh bootstrap") from None
    except UnicodeDecodeError:
        raise Failure(f"{VIEWED_KEYS} is not a file of keys") from None
    keys = text.removesuffix("\n").split("\n")
    if not all(re.fullmatch("[0-9a-f]{64}", key) and len(set(key)) >= 8 for key in keys) or len(set(keys)) != len(keys) or len(keys) > MAX_VIEWED_KEYS:
        raise Failure(f"{VIEWED_KEYS} is not a file of keys")
    return keys


def write_viewed_keys(keys):
    """The whole file or nothing: whoever reads it meanwhile, or after an interruption, finds the one of before or the new one."""
    VIEWED_KEYS.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    descriptor, name = tempfile.mkstemp(dir=VIEWED_KEYS.parent, prefix=".new-")  # 0600
    try:
        with open(descriptor, "w", encoding="ascii", newline="\n") as file:
            file.write("".join(key + "\n" for key in keys))
            file.flush()
            os.fsync(file.fileno())
        os.replace(name, VIEWED_KEYS)
    except BaseException:
        pathlib.Path(name).unlink(missing_ok=True)
        raise


def viewed_rows():
    """How many rows of the core's ledger each key has named, by the name of the key."""
    core = DATABASES[0]
    if schema_version(core) is None:
        return {}
    return {name: int(rows) for name, rows in core.lines("SELECT split_part(target_id, '.', 2), count(*) FROM identivyr.ledger_event "
                                                         "WHERE target_type IN ('observed_object', 'observed_identity') GROUP BY 1 ORDER BY 1")}


def core_was_never_made():
    """Whether this installation has no database of the core yet. If Docker does not say, False."""
    listed = subprocess.run(["docker", "volume", "ls", "--quiet", "--filter", f"name={PROJECT}_platform-pg-data"], capture_output=True, text=True)
    return listed.returncode == 0 and f"{PROJECT}_platform-pg-data" not in listed.stdout.split()


def create_viewed_key(without_the_old_rows=False):
    if VIEWED_KEYS.exists():
        viewed_keys()
        print("create-viewed-key: there is one already, kept")
        return
    if not without_the_old_rows:
        try:
            rows = {} if core_was_never_made() else viewed_rows()
        except (Failure, OSError):
            print("create-viewed-key: WARNING: the core's database does not answer, so it is not known whether its ledger already names objects "
                  f"with a key. If this installation had one, put it back in {VIEWED_KEYS} before the core starts")
            rows = {}
        if rows:
            raise Failure(f"the key is missing, and {sum(rows.values())} rows of the ledger were named with {', '.join(rows)}: put {VIEWED_KEYS} back "
                          "from its copy. If it is lost, those rows can never be searched for an account again: "
                          "maintenance.py create-viewed-key --without-the-old-rows makes another key")
    write_viewed_keys([secrets.token_hex(32)])
    print(f"create-viewed-key: {VIEWED_KEYS} created. Copy it, apart from the backups of the database")


def list_viewed_keys():
    names = [viewed_key_name(key) for key in viewed_keys()]
    rows = viewed_rows()
    for place, name in enumerate(names):
        print(f"list-viewed-keys: {name} {'writes and searches' if place == 0 else 'searches'}, {rows.get(name, 0)} rows")
    for name in rows.keys() - set(names):
        print(f"list-viewed-keys: {name} is not in the file, {rows[name]} rows that nobody can search")


def rotate_viewed_key():
    keys = viewed_keys()
    if len(keys) == MAX_VIEWED_KEYS:
        raise Failure(f"there are {MAX_VIEWED_KEYS} keys already: forget one that is no longer needed first")
    key = secrets.token_hex(32)
    write_viewed_keys([key, *keys])
    print(f"rotate-viewed-key: {viewed_key_name(key)} names the rows from the next start of the core: restart it, and copy {VIEWED_KEYS} again. "
          f"The {len(keys)} of before still search")


def forget_viewed_key(name, destroy):
    keys = viewed_keys()
    names = [viewed_key_name(key) for key in keys]
    if name not in names:
        raise Failure("no key has this name: list-viewed-keys shows them")
    if name == names[0]:
        raise Failure("this key names the new rows: rotate-viewed-key first, and restart the core")
    if not destroy:
        raise Failure("nobody will be able to look for an account in the rows of this key, and it cannot be undone: add --destroy")
    write_viewed_keys([key for key, its in zip(keys, names) if its != name])
    print(f"forget-viewed-key: {name} is no longer in {VIEWED_KEYS}. The core has it in memory and still finds its rows: restart it. "
          "Destroy its copies too")


def warn_of_lost_keys():
    try:
        known = {viewed_key_name(key) for key in viewed_keys()}
    except (Failure, OSError):
        known = set()
    lost = {name: rows for name, rows in viewed_rows().items() if name not in known}
    if lost:
        print(f"restore: WARNING: {sum(lost.values())} rows of the core's ledger were named with keys that are not in {VIEWED_KEYS} ({', '.join(lost)}): "
              "put the keys of that time back, below the ones that are there, or nobody can look for an account in those rows")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    one = commands.add_parser("backup")
    one.add_argument("directory")
    one.add_argument("--only", nargs="+", choices=[db.name for db in DATABASES], default=[])
    one = commands.add_parser("restore")
    one.add_argument("backup")
    one.add_argument("--only", nargs="+", choices=[db.name for db in DATABASES], default=[])
    one.add_argument("--executor-config")
    one.add_argument("--other-version", action="store_true")
    commands.add_parser("compare")
    commands.add_parser("rotate-passwords")
    commands.add_parser("database-tls")
    one = commands.add_parser("create-viewed-key")
    one.add_argument("--without-the-old-rows", action="store_true")
    commands.add_parser("list-viewed-keys")
    commands.add_parser("rotate-viewed-key")
    one = commands.add_parser("forget-viewed-key")
    one.add_argument("name")
    one.add_argument("--destroy", action="store_true")
    arguments = parser.parse_args()
    try:
        match arguments.command:
            case "backup":
                backup(arguments.directory, arguments.only)
            case "restore":
                restore(arguments.backup, arguments.only, arguments.executor_config, arguments.other_version)
            case "compare":
                return 0 if compare() else 1
            case "rotate-passwords":
                rotate_passwords()
            case "database-tls":
                database_tls()
            case "create-viewed-key":
                create_viewed_key(arguments.without_the_old_rows)
            case "list-viewed-keys":
                list_viewed_keys()
            case "rotate-viewed-key":
                rotate_viewed_key()
            case "forget-viewed-key":
                forget_viewed_key(arguments.name, arguments.destroy)
    except (Failure, OSError, ValueError) as e:
        print(f"FAIL: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
