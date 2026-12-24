#!/usr/bin/env python3
"""Backup and restore of Keycloak's database: the accounts, their second factors and the realm (NFR-013).

  keycloak_backup.py backup DIRECTORY      one dump with its counts; Keycloak can keep running
  keycloak_backup.py restore BACKUP --replace-accounts
                                           replaces every account and the realm with the backup's; Keycloak must be stopped

A backup holds the realm's private keys, password hashes and the secrets of the second factors: whoever reads it can sign
in as anybody. It is NOT encrypted. It is written with permissions for its owner only, never inside the repository. Keep it
on an encrypted disk, and apart from the backups of maintenance.py.

An old backup brings old security back: a password that was changed, a second factor or a role that was taken away and an
account that was disabled after it are valid again. The restore says which, if the database that it replaces still knows.
Sessions are never in a backup. Read docs/hardening.md before letting people in.
"""

import argparse
import contextlib
import datetime
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile

from maintenance import HERE, PROJECT, REPOSITORY, SECRETS, SETTINGS, Database, Failure, digest, summary_sql

FORMAT = 1
KIND = "identivyr-keycloak"
DUMP = "keycloak.dump"
KEYCLOAK = Database("keycloak", "postgres", "keycloak", "public", "keycloak", None, False)
# What belongs to one run of Keycloak or to one sign-in. Their rows are not copied, so no session comes back.
SESSIONS = ("auth_session", "jgroups_ping", "offline_client_session", "offline_user_session", "root_auth_session", "single_use_object")
# What people and time change. Every other table is the realm: its settings, clients, roles and keys.
ACCOUNTS = ("admin_event_entity", "credential", "event_entity", "login_failure", "revoked_token", "user_attribute", "user_consent",
            "user_consent_client_scope", "user_entity", "user_required_action", "user_role_mapping")

ACCOUNTS_SQL = """
SELECT json_build_object('name', r.name || '/' || u.username, 'id', u.id, 'enabled', u.enabled,
  'password', (SELECT md5(string_agg(c.secret_data, '|' ORDER BY c.id)) FROM credential c WHERE c.user_id = u.id AND c.type = 'password'),
  'factors', (SELECT coalesce(json_agg(md5(c.type || c.secret_data) ORDER BY c.id), '[]') FROM credential c WHERE c.user_id = u.id AND c.type NOT IN ('password', 'password-history')),
  'actions', (SELECT coalesce(json_agg(a.required_action ORDER BY a.required_action), '[]') FROM user_required_action a WHERE a.user_id = u.id),
  'roles', (SELECT coalesce(json_agg(k.name ORDER BY k.name), '[]') FROM user_role_mapping m JOIN keycloak_role k ON k.id = m.role_id WHERE m.user_id = u.id))
FROM user_entity u JOIN realm r ON r.id = u.realm_id ORDER BY 1::text"""


def described(prefix=""):
    """What the database holds, read in one snapshot; None if Keycloak has never used it."""
    tables = KEYCLOAK.psql(summary_sql(KEYCLOAK)).splitlines()
    if not tables:
        return None
    out = KEYCLOAK.lines(f"BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY; {prefix} {SETTINGS} {' UNION ALL '.join(tables)}; "
                         "SELECT '=version', version, '' FROM migration_model ORDER BY update_time DESC, version DESC LIMIT 1; "
                         "SELECT '=changes', count(*), '' FROM databasechangelog; "
                         "SELECT '=locked', count(*), '' FROM databasechangeloglock WHERE locked; COMMIT;")
    found = {key[1:]: first for key, first, _ in out if key.startswith("=")}
    if found.get("locked") != "0" or "version" not in found:
        raise Failure("Keycloak is preparing its database: wait until it has started")
    return {"keycloakVersion": found["version"], "schemaChanges": int(found["changes"]),
            "tables": {key: {"rows": int(first), "hash": second} for key, first, second in out if not key.startswith("=")}}


def program_version():
    """The version of Keycloak that this lab runs, as compose.yaml pins it."""
    return re.search(r"keycloak/keycloak:([0-9.]+)@sha256:", (HERE / "compose.yaml").read_text(encoding="utf-8"))[1]


# --- Backup -----------------------------------------------------------------------------------------------------


def backup(directory):
    target = pathlib.Path(directory).expanduser().resolve()
    if target == REPOSITORY or REPOSITORY in target.parents:
        raise Failure("a backup does not belong in the repository")
    os.umask(0o077)
    where = target / f"identivyr-keycloak-{datetime.datetime.now(datetime.UTC).strftime('%Y%m%dT%H%M%SZ')}"
    where.mkdir(parents=True)
    try:
        manifest = dump(where)
        (where / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    except BaseException:
        # Without its manifest it is not a copy that can be restored.
        shutil.rmtree(where)
        raise
    print(f"backup: {where}")
    print(f"backup: Keycloak {manifest['keycloakVersion']}, {manifest['tables']['user_entity']['rows']} accounts, as at {manifest['takenAt']}")
    print("backup: NOT encrypted, and whoever reads it can sign in as anybody: keep it on an encrypted disk, apart from the other backups")


def dump(where):
    # The dump and the counts are of the same instant: this session keeps its snapshot open for both.
    holder = subprocess.Popen(KEYCLOAK.command("psql", "--no-psqlrc", "-qtAX", "-v", "ON_ERROR_STOP=1", "-d", KEYCLOAK.database),
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        holder.stdin.write("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY; SELECT now(), pg_export_snapshot();\n")
        holder.stdin.flush()
        taken, _, snapshot = holder.stdout.readline().strip().partition("|")
        if not snapshot:
            raise Failure("Keycloak's database cannot be read: is the lab up?")
        found = described(f"SET TRANSACTION SNAPSHOT '{snapshot}';")
        if found is None:
            raise Failure("Keycloak's database is empty: there is nothing to copy")
        for table in SESSIONS:
            found["tables"][table] = {"rows": 0, "hash": "0"}
        path = where / DUMP
        with path.open("wb") as out:
            result = subprocess.run(KEYCLOAK.command("pg_dump", "--format=custom", f"--snapshot={snapshot}",
                                                     *(f"--exclude-table-data={KEYCLOAK.schema}.{table}" for table in SESSIONS), "-d", KEYCLOAK.database),
                                    stdout=out, stderr=subprocess.PIPE)
        if result.returncode:
            raise Failure(f"pg_dump failed: {result.stderr.decode(errors='replace').strip()[-600:]}")
        return {"format": FORMAT, "kind": KIND, "project": PROJECT, "takenAt": taken, "sha256": digest(path), **found}
    finally:
        holder.stdin.close()
        holder.wait()


# --- Restore ----------------------------------------------------------------------------------------------------


def checked_manifest(where):
    """The manifest, once the copy is known to be whole and of a kind that this program can put back."""
    manifest = json.loads((where / "manifest.json").read_text(encoding="utf-8"))
    if not isinstance(manifest, dict) or manifest.get("kind") != KIND or manifest.get("format") != FORMAT:
        raise Failure("this is not a backup of Keycloak in the format of this program")
    tables = manifest.get("tables")
    if not isinstance(tables, dict) or not all(isinstance(manifest.get(k), str) for k in ("sha256", "takenAt", "keycloakVersion")) \
            or not isinstance(manifest.get("schemaChanges"), int) or "user_entity" not in tables \
            or not all(re.fullmatch("[a-z0-9_]+", name) and isinstance(entry, dict) and isinstance(entry.get("rows"), int)
                       and re.fullmatch("-?[0-9]+", str(entry.get("hash"))) for name, entry in tables.items()):
        raise Failure("the manifest is incomplete")
    if digest(where / DUMP) != manifest["sha256"]:
        raise Failure(f"{DUMP} is not the file that was written")
    if any(tables.get(table, {"rows": 0})["rows"] for table in SESSIONS):
        raise Failure("the backup holds sessions: this program does not write such a copy")
    return manifest


def compose(*arguments):
    result = subprocess.run(["docker", "compose", "--project-name", PROJECT, "--project-directory", str(HERE), "-f", str(HERE / "compose.yaml"), *arguments],
                            capture_output=True, text=True)
    if result.returncode:
        raise Failure(f"docker compose {arguments[0]}: {result.stderr.strip()[-600:]}")
    return result.stdout.strip()


def accounts():
    return {account["name"]: account for account in map(json.loads, KEYCLOAK.psql(ACCOUNTS_SQL).splitlines())}


def goes_back(before, after):
    """What the backup changes for each account, in words. No secret and no digest of one."""
    said = []
    for name in sorted(before.keys() | after.keys()):
        old, new = before.get(name), after.get(name)
        if old is None:
            said.append(f"{name}: exists again")
        elif new is None:
            said.append(f"{name}: no longer exists, it was created after the backup")
        else:
            said += [f"{name}: {text}" for differs, text in (
                (old["id"] != new["id"], f"has the identifier {new['id']} again, not {old['id']}: both must be declared as the same person's"),
                (not old["enabled"] and new["enabled"], "was disabled, is ENABLED again"),
                (old["enabled"] and not new["enabled"], "is disabled again"),
                (old["password"] != new["password"], "the password is the older one"),
                (old["factors"] != new["factors"], "the second factor is the older one"),
                (set(old["actions"]) - set(new["actions"]), f"no longer has to do at the next sign-in: {', '.join(sorted(set(old['actions']) - set(new['actions'])))}"),
                (set(new["actions"]) - set(old["actions"]), f"has to do again at the next sign-in: {', '.join(sorted(set(new['actions']) - set(old['actions'])))}"),
                (set(new["roles"]) - set(old["roles"]), f"has these roles again: {', '.join(sorted(set(new['roles']) - set(old['roles'])))}"),
                (set(old["roles"]) - set(new["roles"]), f"no longer has these roles: {', '.join(sorted(set(old['roles']) - set(new['roles'])))}")) if differs]
    return said


def table_check(tables):
    """SQL that fails, and with it the whole transaction, unless the database holds exactly what the manifest says."""
    names = ", ".join(f"'{name}'" for name in sorted(tables))
    checks = "\n".join(
        f"IF (SELECT count(*) || '|' || coalesce(sum(hashtextextended(t::text, 0)), 0) FROM {KEYCLOAK.schema}.\"{name}\" t) <> '{entry['rows']}|{entry['hash']}' "
        f"THEN RAISE EXCEPTION 'table {name} differs from the backup'; END IF;" for name, entry in sorted(tables.items()))
    return (f"{SETTINGS} SET search_path = {KEYCLOAK.schema};\nDO $check$ BEGIN\n"
            f"IF (SELECT array_agg(relname::text ORDER BY relname::text COLLATE \"C\") FROM pg_class WHERE relnamespace = '{KEYCLOAK.schema}'::regnamespace AND relkind IN ('r', 'p')) "
            f"<> (SELECT array_agg(n ORDER BY n COLLATE \"C\") FROM unnest(ARRAY[{names}]) n) THEN RAISE EXCEPTION 'the tables are not those of the backup'; END IF;\n"
            f"{checks}\nEND $check$;\n")


def replace(where, manifest):
    """All or nothing. COMMIT is sent only after PostgreSQL has said that every table was compared: if this program ends
    before, PostgreSQL rolls back, whatever part of the script it had received."""
    script = KEYCLOAK.run("pg_restore", "--file=-", "--exit-on-error", input=(where / DUMP).read_bytes())
    # As Keycloak's own role, not as the administrator: what is in the file can do no more than Keycloak can.
    command = KEYCLOAK.command("sh", "-c", 'PGPASSWORD="$(cat /run/secrets/keycloak_db_password)" exec psql --no-psqlrc -qtAX -v ON_ERROR_STOP=1 '
                                           f'-h 127.0.0.1 -U keycloak -d {KEYCLOAK.database}')
    compared = False
    with tempfile.TemporaryFile() as errors:
        process = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=errors)
        # psql closes its input when it stops at an error. What it wrote in errors says why.
        with contextlib.suppress(BrokenPipeError):
            process.stdin.write(b"BEGIN;\nSET client_min_messages = warning;\n\\o /dev/null\nDROP OWNED BY CURRENT_USER;\n" + script + b"\n"
                                + table_check(manifest["tables"]).encode() + b"\\o\nSELECT 'compared';\n")
            process.stdin.flush()
            compared = process.stdout.readline() == b"compared\n"
            if compared:
                process.stdin.write(b"COMMIT;\n")
        with contextlib.suppress(BrokenPipeError):
            process.stdin.close()
        process.stdout.close()
        if process.wait() or not compared:
            errors.seek(0)
            said = "the connection ended at COMMIT, restore again" if compared else "nothing was replaced"
            raise Failure(f"{KEYCLOAK.service}: {said}: {errors.read().decode(errors='replace').strip()[-600:]}")


def restore(source, replace_accounts=False):
    where = pathlib.Path(source).expanduser().resolve()
    # Everything is checked before anything is replaced.
    manifest = checked_manifest(where)
    if manifest["keycloakVersion"] != program_version():
        raise Failure(f"the backup is of Keycloak {manifest['keycloakVersion']}, this lab runs {program_version()}: use the version of the product that made it")
    if any(compose("ps", "--all", "--quiet", "--status", status, "keycloak") for status in ("running", "paused", "restarting")):
        raise Failure("Keycloak is running: stop it first (docker compose … stop keycloak)")
    sessions = KEYCLOAK.psql("SELECT count(*) FROM pg_stat_activity WHERE usename = 'keycloak'")
    if sessions != "0":
        raise Failure(f"Keycloak's database is in use by {sessions} session(s)")
    now = described()
    if now and (now["keycloakVersion"], now["schemaChanges"]) != (manifest["keycloakVersion"], manifest["schemaChanges"]):
        raise Failure(f"the database is of Keycloak {now['keycloakVersion']} ({now['schemaChanges']} changes), the backup of "
                      f"{manifest['keycloakVersion']} ({manifest['schemaChanges']})")
    if not replace_accounts:
        raise Failure("this replaces every account, password, second factor and role, and the realm with its keys, with those of "
                      f"{manifest['takenAt']}: add --replace-accounts")
    before = accounts() if now else {}
    replace(where, manifest)
    print(f"restore: Keycloak {manifest['keycloakVersion']}, {manifest['tables']['user_entity']['rows']} accounts, as at {manifest['takenAt']}; no session")
    if now:
        settings = sorted(name for name, entry in manifest["tables"].items() if name not in ACCOUNTS + SESSIONS and now["tables"].get(name) != entry)
        for line in goes_back(before, accounts()):
            print(f"restore: CHECK {line}")
        if settings:
            print(f"restore: CHECK the realm (settings, clients, roles or keys) is the older one too: {', '.join(settings)}")
    else:
        print(f"restore: CHECK nothing to compare with: every password, second factor, role or account taken away after {manifest['takenAt']} is valid again")
    secret = SECRETS / "approval-runtime/approval_oidc_client_secret"
    kept = KEYCLOAK.psql("SELECT c.secret FROM client c JOIN realm r ON r.id = c.realm_id WHERE r.name = 'identivyr-admin' AND c.client_id = 'identivyr-approval-authority'")
    if not secret.exists() or secret.read_text(encoding="utf-8").strip() != kept:
        print(f"restore: CHECK {secret} is not the secret that the backup's realm knows: put back the file of that time, or nobody can sign in to the authority")
    print("restore: before letting people in read docs/hardening.md, §11")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("backup").add_argument("directory")
    one = commands.add_parser("restore")
    one.add_argument("backup")
    one.add_argument("--replace-accounts", action="store_true")
    arguments = parser.parse_args()
    try:
        if arguments.command == "backup":
            backup(arguments.directory)
        else:
            restore(arguments.backup, arguments.replace_accounts)
    except (Failure, OSError, ValueError) as e:
        print(f"FAIL: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
