#!/usr/bin/env python3
"""Proves backup, restore and renewal of credentials on the running lab (H-1).

  recovery_check.py        needs a lab that is up and migrated, best after `admin-plane.sh discover`, with no
                           application running, and the built jars. Deletes the three databases of the lab project
                           and restores them, so it refuses the default project.

A copy older than its ledger is a restore like any other. What the other components make of it is proven where they
meet: the remediation gate (infra/remediation-gate).
"""

import contextlib
import hashlib
import io
import os
import pathlib
import shutil
import struct
import subprocess
import sys
import tempfile
import time

import maintenance
from maintenance import DATABASES, Failure, HERE, PROJECT, REPOSITORY, SECRETS

CORE, APPROVAL, EXECUTOR = DATABASES
PORTS = {"platform-db": os.environ.get("IDV_LAB_PLATFORM_DB_PORT", "15432"), "approval-db": os.environ.get("IDV_LAB_APPROVAL_DB_PORT", "15433"),
         "executor-db": os.environ.get("IDV_LAB_EXECUTOR_DB_PORT", "15434")}


def check(condition, text):
    if not condition:
        raise Failure(text)
    print(f"ok   {text}")


def refused(text, call, *arguments):
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            call(*arguments)
    except Failure as e:
        check(text in str(e), f"refused: {e}")
    else:
        raise Failure(f"not refused: {text}")


def quietly(call, *arguments):
    with contextlib.redirect_stdout(io.StringIO()) as out:
        call(*arguments)
    return out.getvalue()


def java(app, command, **environment):
    jar = next((REPOSITORY / f"backend/apps/{app}/target").glob(f"{app}-*-exec.jar"))
    result = subprocess.run(["java", "-jar", str(jar), command], env={**os.environ, **environment}, capture_output=True, text=True)
    return result.returncode, result.stdout + result.stderr


def verify_ledgers():
    """The end of each ledger, once its whole chain has been verified by the product."""
    ends = []
    for app, environment in (("core-app", {"IDENTIVYR_CORE_SECRETS_DIR": str(SECRETS / "core-runtime"), "IDENTIVYR_PLATFORM_DB_PORT": PORTS["platform-db"]}),
                             ("approval-authority-app", {"IDENTIVYR_APPROVAL_SECRETS_DIR": str(SECRETS / "approval-runtime"),
                                                         "IDENTIVYR_APPROVAL_DB_URL": f"jdbc:postgresql://127.0.0.1:{PORTS['approval-db']}/approval"})):
        code, out = java(app, "verify-ledger", **environment)
        line = next((x for x in out.splitlines() if x.startswith("verify-ledger:")), out[-300:])
        check(code == 0, f"{app}: {line}")
        ends.append(line.rsplit(" last ", 1)[1])
    return ends


def compose(*arguments):
    subprocess.run(["docker", "compose", "--project-name", PROJECT, "--project-directory", str(HERE), "-f", str(HERE / "compose.yaml"), *arguments],
                   check=True, capture_output=True)


def from_nothing():
    """The three databases as the init scripts make them on a new host."""
    services = [db.service for db in DATABASES]
    compose("rm", "--stop", "--force", *services)
    for volume in ("platform-pg-data", "approval-pg-data", "executor-pg-data"):
        subprocess.run(["docker", "volume", "rm", f"{PROJECT}_{volume}"], check=True, capture_output=True)
    compose("up", "--detach", "--wait", "--wait-timeout", "180", *services)


def append(db, event):
    """One more event, as a core that went on would leave it. Its hash is made up: only a verification would see that."""
    db.psql(f"INSERT INTO {db.schema}.ledger_event SELECT (jsonb_populate_record(e, jsonb_build_object('sequence', e.sequence + 1, "
            f"'event_id', '{event}', 'prev_hash', '\\x' || encode(e.hash, 'hex'), 'hash', '\\x' || encode(sha256(e.hash || '{event}'::bytea), 'hex')))).* FROM {db.schema}.ledger_event e ORDER BY sequence DESC LIMIT 1")


def tell_authority(core):
    """As a submission of the core does."""
    APPROVAL.psql(f"INSERT INTO approval.core_checkpoint (sequence, hash, recorded_at) VALUES ({core['ledger']['sequence']}, '\\x{core['ledger']['hash']}', now())")


def first_events(count):
    """Gives an empty core ledger some events, encoded here as LedgerHashing says: a lab that nobody has signed in to has none."""
    def text(value):
        return struct.pack(">I", len(value.encode())) + value.encode()
    previous = bytes(32)
    for sequence in range(1, count + 1):
        fields = (f"00000000-0000-4000-8000-{sequence:012x}", "AUDIT", "lab.recovery_check", "2026-01-01T00:00:00.000000Z", "SYSTEM", "recovery-check",
                  "recovery-check", "recovery-check", "lab", "SUCCESS", "{}")
        content = (b"IDENTIVYR/ledger-event/v1\0" + struct.pack(">Q", sequence) + b"".join(map(text, fields[:3])) + struct.pack(">I", 1)
                   + b"".join(map(text, fields[3:9])) + b"\0" + b"".join(map(text, fields[9:])) + struct.pack(">I", 0) + previous)
        digest = hashlib.sha256(content).digest()
        CORE.psql("INSERT INTO identivyr.ledger_event (event_id, record_class, event_type, occurred_at, actor_type, actor_id, correlation_id, source_component, "
                  "source_channel, outcome, payload, sequence, schema_version, hash_version, prev_hash, hash) VALUES ("
                  + ", ".join(f"'{f}'" for f in fields) + f", {sequence}, 1, 1, '\\x{previous.hex()}', '\\x{digest.hex()}')")
        previous = digest


def certificate_of(db):
    shown = subprocess.run(["openssl", "s_client", "-starttls", "postgres", "-connect", f"127.0.0.1:{PORTS[db.service]}"], input=b"", capture_output=True).stdout.decode()
    begin, end = "-----BEGIN CERTIFICATE-----", "-----END CERTIFICATE-----"
    return shown[shown.index(begin):shown.index(end) + len(end)]


def stops(db, where):
    (where / f"{db.name}.dump").touch()
    raise Failure("stopped")


def main():
    if PROJECT == "identivyr-admin":
        raise Failure("set IDV_LAB_PROJECT: this check deletes the databases of its project")
    work = pathlib.Path(tempfile.mkdtemp(prefix="idv-recovery-"))
    try:
        run(work)
    finally:
        shutil.rmtree(work)
    print("recovery check: passed")


def run(work):
    halt = work / "halt"
    executor = work / "executor.properties"
    executor.write_text(f"executor.identity=x\nexecutor.halt-file={halt}\n", encoding="utf-8")
    if CORE.psql("SELECT count(*) FROM identivyr.ledger_event") == "0":
        first_events(3)
    before = {db.name: maintenance.describe(db) for db in DATABASES}
    check(before["core"]["ledger"]["sequence"] > 0, f"the core's ledger has {before['core']['ledger']['sequence']} events to lose")
    ends = verify_ledgers()

    # --- The copy
    refused("does not belong in the repository", maintenance.backup, REPOSITORY / ".lab-data")
    quietly(maintenance.backup, work / "copies")
    copy = next((work / "copies").iterdir())
    check(all((p.stat().st_mode & 0o077) == 0 for p in [copy, *copy.iterdir()]), "the copy is readable by its owner only")
    secrets = [p.read_bytes().strip() for p in SECRETS.rglob("*") if p.is_file() and not p.name.endswith(".pem") and p.stat().st_size < 5000]
    secrets += [line for key in SECRETS.rglob("*.pem") if b"PRIVATE" in key.read_bytes() for line in key.read_bytes().splitlines()[1:2]]
    plain = b"".join(db.run("pg_restore", "--file=-", input=(copy / f"{db.name}.dump").read_bytes()) for db in DATABASES)
    check(not any(s in plain for s in secrets) and b"SCRAM-SHA-256$" not in plain, f"none of {len(secrets)} secrets of the lab is in the copy")

    quietly(maintenance.backup, work / "core-only", ["core"])
    part = next((work / "core-only").iterdir())
    refused("has no database 'executor'", maintenance.restore, part, ["executor"], executor)
    real, maintenance.dump = maintenance.dump, stops
    refused("stopped", maintenance.backup, work / "failed")
    maintenance.dump = real
    check(not any((work / "failed").iterdir()), "a backup that fails leaves nothing that looks like a copy")

    # --- From nothing
    refused("needs --executor-config", maintenance.restore, copy, [], None)
    for number, line in enumerate((f"#executor.halt-file={halt}", "executor.halt-file=halt", f"executor.halt-file={work}",
                                   f"executor.halt-file={halt}\nexecutor.halt-file: {work}/another",
                                   f"executor.halt-file={halt}\nexecutor.halt\\u002dfile={work}/another", f"executor.halt-file={halt}\nexecutor.halt\\\n-file={work}/another")):
        wrong = work / f"wrong-{number}"
        wrong.write_text(line + "\n", encoding="utf-8")
        refused("executor.halt-file", maintenance.restore, copy, [], wrong)
    broken = work / "broken"
    shutil.copytree(copy, broken)
    with (broken / "core.dump").open("r+b") as file:
        file.seek(2000)
        file.write(b"\0\0\0\0")
    refused("is not the file that was written", maintenance.restore, broken, [], executor)
    check(not halt.exists() and maintenance.describe(CORE) == before["core"], "a damaged copy replaces nothing")
    version = before["core"]["schemaVersion"]
    CORE.psql("CREATE TABLE identivyr.of_a_later_version (x int);\nINSERT INTO identivyr.flyway_schema_history SELECT 1000, '99', description, type, script, checksum, "
              "installed_by, installed_on, execution_time, success FROM identivyr.flyway_schema_history ORDER BY installed_rank DESC LIMIT 1;")
    refused(f"has schema 99, the backup {version}", maintenance.restore, copy, ["core"], None)
    check(maintenance.describe(CORE)["schemaVersion"] == 99, "a database of another version is left as it is")
    quietly(maintenance.restore, copy, ["core"], None, True)
    check(maintenance.describe(CORE) == before["core"], "with --other-version the core goes back to the copy's schema")
    from_nothing()
    refused("has no tables", maintenance.describe, CORE)
    quietly(maintenance.restore, copy, [], executor)
    check(halt.exists(), "the executor is halted")
    check({db.name: maintenance.describe(db) for db in DATABASES} == before, "every table of the three databases has the rows it had")
    check(verify_ledgers() == ends, "both ledgers are whole and end where they ended")

    # --- Over a database that has gone on: what came later is gone, and nothing is left half done
    append(CORE, "00000000-0000-4000-8000-0000000000aa")
    later = maintenance.describe(CORE)
    check(later["ledger"]["sequence"] == before["core"]["ledger"]["sequence"] + 1, "the core's ledger went on after the copy")
    tell_authority(later)
    check("the last is event" in quietly(maintenance.compare), "the authority has been told of its last event")
    with subprocess.Popen(CORE.command("sh", "-c", 'PGPASSWORD="$(cat /run/secrets/identivyr_app_db_password)" psql -h 127.0.0.1 -U identivyr_app '
                                       '-d identivyr -c "SELECT pg_sleep(15)"'), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL):
        while CORE.psql("SELECT count(*) FROM pg_stat_activity WHERE usename = 'identivyr_app'") == "0":
            time.sleep(0.2)
        refused("is in use by 1 session", maintenance.restore, copy, ["core"], None)
    check("does not reach event" in quietly(maintenance.restore, copy, ["core"], None), "the restore warns that the authority knows of a later event")
    check(maintenance.describe(CORE) == before["core"], "the older copy is restored over it")
    append(CORE, "00000000-0000-4000-8000-0000000000bb")
    append(CORE, "00000000-0000-4000-8000-0000000000cc")
    tell_authority(maintenance.describe(CORE))
    check(f"has another event {later['ledger']['sequence']}" in quietly(maintenance.compare), "it goes on differently and the authority accepts its longer ledger: the comparison still finds the loss")
    quietly(maintenance.restore, copy, ["core"], None)
    check(verify_ledgers() == ends, "its ledger is whole: only its end, kept elsewhere, shows that something is missing")

    # --- Certificates
    first = {db.name: certificate_of(db) for db in DATABASES}
    kept = work / "tls"
    shutil.move(SECRETS / "database-tls", kept)
    subprocess.run([str(HERE / "admin-plane.sh"), "bootstrap"], check=True, capture_output=True)
    code, out = java("approval-authority-app", "verify-ledger", IDENTIVYR_APPROVAL_SECRETS_DIR=str(SECRETS / "approval-runtime"),
                     IDENTIVYR_APPROVAL_DB_URL=f"jdbc:postgresql://127.0.0.1:{PORTS['approval-db']}/approval")
    check(code == 2, "a server with the old certificate is refused once the clients have the new one")
    quietly(maintenance.database_tls)
    check(all(certificate_of(db) != first[db.name] for db in DATABASES), "the three databases show new certificates, without a restart")
    check(verify_ledgers() == ends, "their clients are back")

    # --- Passwords
    old = work / "old"
    shutil.copytree(SECRETS / "approval-runtime", old)
    with subprocess.Popen(APPROVAL.command("sh", "-c", 'PGPASSWORD="$(cat /run/secrets/approval_app_db_password)" psql -h 127.0.0.1 -U approval_app '
                                           '-d approval -c "SELECT pg_sleep(60)"'), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) as session:
        while APPROVAL.psql("SELECT count(*) FROM pg_stat_activity WHERE usename = 'approval_app'") == "0":
            time.sleep(0.2)
        quietly(maintenance.rotate_passwords)
        check(session.wait(20) != 0, "a session opened with the old password is closed")
    check(verify_ledgers() == ends, "the new passwords work")
    code, _ = java("approval-authority-app", "verify-ledger", IDENTIVYR_APPROVAL_SECRETS_DIR=str(old),
                   IDENTIVYR_APPROVAL_DB_URL=f"jdbc:postgresql://127.0.0.1:{PORTS['approval-db']}/approval")
    check(code == 2, "the old password is refused")

    # --- A database made before TLS
    for db in DATABASES:
        db.run("sh", "-c", 'sed -i "s/^hostssl /host    /" "$PGDATA/pg_hba.conf"')
        db.psql("ALTER SYSTEM SET ssl = off;\nSELECT pg_reload_conf();")
    code, _ = java("approval-authority-app", "verify-ledger", IDENTIVYR_APPROVAL_SECRETS_DIR=str(SECRETS / "approval-runtime"),
                   IDENTIVYR_APPROVAL_DB_URL=f"jdbc:postgresql://127.0.0.1:{PORTS['approval-db']}/approval")
    check(code == 2, "a database without TLS is refused")
    quietly(maintenance.database_tls)
    check(verify_ledgers() == ends, "it takes its certificate and loses nothing")


if __name__ == "__main__":
    try:
        main()
    except (Failure, OSError, subprocess.CalledProcessError) as e:
        print(f"FAIL: {e} {(getattr(e, 'stderr', b'') or b'')[-400:]}", file=sys.stderr)
        sys.exit(1)
