#!/usr/bin/env python3
"""Proves that a restore that is stopped leaves the database whole: as it was, or as the copy is.

  interrupted_restore.py [CONTAINER]    needs the database platform-db of a lab that is up, or a container of the same image.
                                        It works in a database of its own there, which it removes.

`admin-plane.sh lifecycle` runs it. The restore is maintenance.put_back in another process, stopped with SIGKILL: no code of
that process runs after it.
"""

import contextlib
import io
import json
import os
import pathlib
import shutil
import signal
import subprocess
import sys
import tempfile
import time

import maintenance
from maintenance import Database, Failure

NAME = "interrupted_restore"
ROWS = 150_000


def check(condition, text):
    if not condition:
        raise Failure(text)
    print(f"ok   {text}")


def eventually(condition, text):
    end = time.monotonic() + 60
    while not condition():
        if time.monotonic() > end:
            raise Failure(f"not within 60 s: {text}")
        time.sleep(0.02)


class Case:
    """A database with one copy, and with other rows than the copy."""

    def __init__(self, db, work, rows):
        self.db, self.where = db, work / f"copy-{rows}"
        self.where.mkdir()
        db.psql(f"DROP SCHEMA IF EXISTS {db.schema} CASCADE; CREATE SCHEMA {db.schema}; SET search_path = {db.schema}; "
                "CREATE TABLE flyway_schema_history (version text, success boolean); INSERT INTO flyway_schema_history VALUES ('1', true); "
                f"CREATE TABLE a_first AS SELECT g AS id, repeat(md5(g::text), 10) AS v FROM generate_series(1, {rows}) g; "
                "ALTER TABLE a_first ADD PRIMARY KEY (id); CREATE TABLE b_second AS SELECT g AS id FROM generate_series(1, 1000) g;")
        self.entry = maintenance.dump(db, self.where)
        (self.where / "entry.json").write_text(json.dumps(self.entry), encoding="utf-8")
        self.copy = maintenance.describe(db)
        db.psql(f"INSERT INTO {db.schema}.b_second VALUES (1001); DELETE FROM {db.schema}.a_first WHERE id <= 5;")
        self.before = maintenance.describe(db)

    def start(self):
        """A restore in a process group of its own, with the docker client that carries its input."""
        return subprocess.Popen([sys.executable, __file__, "put-back", str(self.where), *([self.db.container] if self.db.container else [])],
                                start_new_session=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)

    def others(self, condition="true"):
        return int(self.db.psql(f"SELECT count(*) FROM pg_stat_activity WHERE datname = '{NAME}' AND pid <> pg_backend_pid() AND {condition}"))

    def held(self):
        """A reader that keeps the restore waiting at its first statement, while the script goes into the buffers."""
        reader = subprocess.Popen(self.db.command("psql", "-qtAX", "-d", NAME), stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        reader.stdin.write(f"BEGIN; LOCK TABLE {self.db.schema}.a_first IN ACCESS SHARE MODE; SELECT 1;\n")
        reader.stdin.flush()
        reader.stdout.readline()
        return reader

    def stopped(self, process, everything=False):
        """Kills the restore, alone or with its docker client. True if it was still running."""
        running = process.poll() is None
        if running and everything:
            os.killpg(process.pid, signal.SIGKILL)
        elif running:
            process.kill()
        process.communicate()
        return running

    def now(self):
        eventually(lambda: self.others() == 0, "the stopped restore leaves no session")
        return maintenance.describe(self.db)

    def again(self, text):
        """The same copy, restored to the end; then the later rows once more."""
        with contextlib.redirect_stdout(io.StringIO()):
            maintenance.put_back(self.db, self.where, self.entry)
        check(maintenance.describe(self.db) == self.copy, text)
        self.db.psql(f"INSERT INTO {self.db.schema}.b_second VALUES (1001); DELETE FROM {self.db.schema}.a_first WHERE id <= 5;")
        if maintenance.describe(self.db) != self.before:
            raise Failure("the case could not be made again")


def waiting(case, everything, text):
    reader = case.held()
    process = case.start()
    eventually(lambda: case.others("wait_event_type = 'Lock'") == 1, "the restore waits for the reader")
    time.sleep(1)  # the script fills the buffers
    check(case.stopped(process, everything), f"{text}: killed while running")
    reader.stdin.close()
    reader.wait()
    check(case.now() == case.before, f"{text}: the database is as it was")


def run(work, container=None):
    db = database(container)
    db.psql(f"DROP DATABASE IF EXISTS {NAME} WITH (FORCE);\nCREATE DATABASE {NAME};", "postgres")
    try:
        small = Case(db, work, 10)
        waiting(small, False, "small copy, sent whole before the kill")
        small.again("small copy: the same restore, repeated, is complete")

        large = Case(db, work, ROWS)
        waiting(large, False, "large copy, sent in part")
        if os.name == "posix":  # Windows has no process groups to kill
            waiting(large, True, "large copy, killed with its docker client")

        process = large.start()
        eventually(lambda: db.psql("SELECT count(*) FROM pg_stat_progress_copy WHERE tuples_processed > 1000") != "0", "rows are being copied")
        check(large.stopped(process), "while the rows are copied: killed while running")
        check(large.now() == large.before, "while the rows are copied: the database is as it was")

        process = large.start()
        eventually(lambda: db.psql("SELECT count(*) FROM pg_stat_progress_copy WHERE tuples_processed > 1000") != "0", "rows are being copied")
        db.psql(f"SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = '{NAME}' AND pid <> pg_backend_pid()")
        said = process.communicate()[1].decode()
        check(process.returncode == 1 and "nothing was replaced" in said, "connection lost: the restore says that nothing was replaced")
        check(large.now() == large.before, "connection lost: the database is as it was")

        begun = time.monotonic()
        large.again("large copy: the same restore, repeated, is complete")
        whole = time.monotonic() - begun
        ends = []
        for tenth in range(1, 13):
            process = large.start()
            time.sleep(whole * tenth / 10)
            running = large.stopped(process)
            found = large.now()
            if found not in (large.before, large.copy) or not running and found != large.copy:
                raise Failure(f"killed after {tenth} tenths of the time of a restore: the database is in part the old one and in part the copy")
            ends.append(found == large.copy)
            if found == large.copy:
                large.again("the case is made again")
        check(not ends[0], f"killed at 12 moments: whole every time, {ends.count(False)} as it was and {ends.count(True)} as the copy")

        wrong = {**large.entry, "schemaVersion": 2}
        try:
            maintenance.put_back(db, large.where, wrong)
        except Failure as e:
            check("nothing was replaced" in str(e) and large.now() == large.before, f"a restore that differs from its copy replaces nothing: {e}")
        else:
            raise Failure("a restore that differs from its copy was accepted")
    finally:
        db.psql(f"DROP DATABASE IF EXISTS {NAME} WITH (FORCE);", "postgres")


def database(container):
    return Database(NAME, "platform-db", NAME, "restored", "", "flyway_schema_history", False, container)


def main(arguments):
    if arguments[:1] == ["put-back"]:
        where = pathlib.Path(arguments[1])
        maintenance.put_back(database(*(arguments[2:] or [None])), where, json.loads((where / "entry.json").read_text(encoding="utf-8")))
        return
    work = pathlib.Path(tempfile.mkdtemp(prefix="idv-interrupted-"))
    try:
        run(work, *arguments)
    finally:
        shutil.rmtree(work)
    print("interrupted restore: passed")


if __name__ == "__main__":
    try:
        main(sys.argv[1:])
    except Failure as e:
        sys.exit(f"FAIL: {e}")
