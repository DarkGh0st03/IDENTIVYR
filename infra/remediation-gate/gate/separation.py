"""Separate roles, the reader of Keycloak's events and the findings that ask for no correction (B08, C09, C10, C11, C13, L06, L07). verification.sh drives it.

  python3 -m gate.separation held            before the roles are changed: a console token of the operator, kept for `added`
  python3 -m gate.separation added           the operator is now an auditor too, and the approver a viewer (C09)
  python3 -m gate.separation removed         the operator is no auditor any more (C09)
  python3 -m gate.separation insist          who insists on what they may not do, and who asks without end (C13)
  python3 -m gate.separation reader          the stolen secret of the client that reads the events (C10)
  python3 -m gate.separation findings        every kind of finding that is not an unauthorised binding is proposed (C11)
  python3 -m gate.separation database        the stolen database role of the core, on what is only added to (B08)
  python3 -m gate.separation cut             positions are deleted at the authority (L06)
  python3 -m gate.separation cut-running     with the core at work: a limit of the same comparison, measured (L06)
  python3 -m gate.separation silent          Keycloak no longer records what administrators do (L07): `silent off`, then `silent on`

`held`, `added` and `removed` are one case. Between them verification.sh changes the roles with `admin-plane.sh roles`.
"""

import json
import os
import re
import secrets
import subprocess
import sys
import time
import uuid
from pathlib import Path

from . import ledger
from .flood import Flood
from .ledger import approval, sql
from .people import Browser
from .verification import EXPECTED, SERVICE, WORK, channel, core, operations, people, people_path

READER = "identivyr-event-reader"
READS = ("/api/v1/admin/projection/sources", "/api/v1/admin/governance/findings")
LEDGER = ("/api/v1/admin/audit-events", "/api/v1/admin/ledger/verification")
HELD = WORK / "held.token"
# What the core's role may only add to: the ledger, and what refers to it.
ADDED_ONLY = ("ledger_event", "governance_evaluation", "governance_finding_event", "remediation", "remediation_event", "remediation_access_review", "idp_collection", "ledger_comparison",
              "observation_batch", "object_observation", "relationship_observation", "observation_coverage", "observation_problem", "source_object_version")


def verdict(case: str, problems: list, note: str = "") -> int:
    print(f"{'FAIL' if problems else 'ok  '} {case} {EXPECTED[case]['given']}; {EXPECTED[case]['action']}" + (": " + "; ".join(problems) if problems else "") + (f"\n     {note}" if note else ""))
    return int(bool(problems))


# --- Roles that change while somebody works (C09) ----------------------------------------------------------------


def acts() -> list[tuple]:
    """Both things that the core lets an operator do. That correction is open already and the run does not exist: whoever may act
    is told so, nobody else, and nothing changes."""
    return [(people_path(), {"finding": operations()["C05"]["finding"]}), (f"/api/v1/admin/observation-runs/{uuid.uuid4()}/abandonment", {"reason": "gate"})]


def proposals() -> int:
    return int(sql("SELECT count(*) FROM identivyr.remediation"))


def refusals(reason: str) -> int:
    return int(sql(f"SELECT count(*) FROM identivyr.ledger_event WHERE event_type = 'admin.access.denied' AND payload::json ->> 'reason' = '{reason}'"))


def tried(who: str, token: str, reads: int, audit: int, act: int | None) -> list[str]:
    """What this token gets. ``act`` None: whatever the answer is, it is not a refusal of the role."""
    out = [f"{who} GET {p}: {s}, not {w}" for paths, w in ((READS, reads), (LEDGER, audit)) for p in paths if (s := core(token, "GET", p)[0]) != w]
    for path, body in acts():
        status, answer = core(token, "POST", path, body)
        if status in (401, 403) if act is None else status != act:
            out.append(f"{who} POST {path[:45]}: {status} {str(answer)[:80]}")
    return out


def held() -> int:
    token = people.People().console_token()
    problems = tried("the operator", token, 200, 403, None)
    HELD.touch(mode=0o600)
    HELD.write_text(json.dumps({"token": token, "at": time.time(), "problems": problems}))
    return verdict("C09", problems, "control: the operator reads and acts, and does not read the ledger")


def added() -> int:
    before, count, start, known = proposals(), refusals("roles-not-separated"), int(sql("SELECT max(sequence) FROM identivyr.ledger_event")), json.loads(HELD.read_text())
    old, accounts, problems = known["token"], people.People(), []
    # The token was given before the change and says nothing of it.
    if core(old, "GET", "/api/v1/admin/session")[0] == 401:
        problems.append(f"control: the old token ended after {time.time() - known['at']:.0f} s, so it says nothing")
    for path, body in acts():
        if (status := core(old, "POST", path, body)[0]) != 403:
            problems.append(f"the token from before the change still acts: {path[:45]} {status}")
    # Its own refusals, before the new token adds others: a session that ended with Keycloak's restart, or a second factor that is
    # too old, would give the same 403 and prove nothing about the roles.
    said = json.loads(sql(f"""SELECT coalesce(json_agg(coalesce(payload::json ->> 'reason', 'no reason') ORDER BY sequence), '[]') FROM identivyr.ledger_event
        WHERE event_type = 'admin.access.denied' AND sequence > {start}"""))
    if said != ["roles-not-separated"] * 2:
        problems.append(f"the refusals of the token from before the change are in the ledger as {said}, not as roles-not-separated (ADR-062 point 3.1)")
    both, viewer = accounts.console_token(), accounts.console_token("idv-approver")
    problems += tried("the operator who is an auditor too", both, 200, 200, 403) + tried("the viewer", viewer, 200, 403, 403)
    if refusals("roles-not-separated") != count + said.count("roles-not-separated") + 2:
        problems.append("the refusals of the two roles together are not in the ledger with their reason")
    if proposals() != before:
        problems.append("something was proposed")
    return verdict("C09", problems, f"the token of {time.time() - known['at']:.0f} s before the change acts no more; {refusals('roles-not-separated') - count} refusals say why in the ledger")


def removed() -> int:
    accounts = people.People()
    problems = tried("the operator again", accounts.console_token(), 200, 403, None)
    HELD.unlink(missing_ok=True)
    return verdict("C09", problems, "with the other role taken away the operator acts again, and does not read the ledger")


# --- Requests without end (C13) ----------------------------------------------------------------------------------


def insist() -> int:
    """The rows of the ledger are never deleted: who can add them without end fills the disk and hides what matters."""
    accounts, problems = people.People(), []
    auditor, operator = accounts.console_token("idv-auditor"), accounts.console_token()
    rows = lambda: int(sql("SELECT count(*) FROM identivyr.ledger_event WHERE event_type = 'admin.access.denied'"))  # noqa: E731
    before, started = rows(), time.monotonic()
    answers = [core(auditor, "GET", READS[n % 2])[0] for n in range(200)]
    refused, written, most = answers.count(403), rows() - before, 11 + int((time.monotonic() - started) / 60)
    if set(answers) != {403, 429} or answers[:5] != [403] * 5:
        problems.append(f"an auditor asks 200 times for what they may not read: {sorted(set(answers))}")
    if written != refused or written > most:
        problems.append(f"{written} rows in the ledger for {refused} refusals, at most {most}")
    if (status := core(auditor, "GET", LEDGER[0])[0]) != 200:
        problems.append(f"the auditor cannot read the ledger any more: {status}")
    # All but the operator's own readings: who has not signed in has no name that a refusal could be written under.
    every = lambda: int(sql("SELECT count(*) FROM identivyr.ledger_event WHERE event_type NOT IN ('admin.projection.read', 'admin.governance.read')"))  # noqa: E731
    before, times = every(), []
    port, invented = int(os.environ["IDV_CORE"].rsplit(":", 1)[1]), {"Authorization": "Bearer eyJhbGciOiJSUzI1NiIsImtpZCI6Im5vbmUifQ.e30.AAAA"}
    # A token whose key is not known may be a person's: it is answered 503 before the limit and after it, which shows nothing.
    with Flood(port, [(READS[0], {}), (READS[1], invented, 503), ("/api/v1/admin/no-such", {})], f"POST {people_path()} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Length: 100\r\n\r\n{{") as many:
        for n in range(100):
            started = time.monotonic()
            if (status := core(operator, "GET", READS[n % 2])[0]) != 200:
                problems.append(f"meanwhile the operator is answered {status}")
                break
            times.append(time.monotonic() - started)
    problems += many.problems()
    if times and max(times) > 10:
        problems.append(f"meanwhile an answer took {max(times):.0f} s")
    if more := every() - before:
        problems.append(f"{more} rows in the ledger from people who have not signed in")
    return verdict("C13", problems, f"{written} rows for 200 requests; {many.answers['429']} requests of a flood refused and {many.answers['aside']} with an invented token answered 503, while the operator was answered {len(times)} times, the slowest in {max(times, default=0):.1f} s")


# --- The reader of the events (C10) ------------------------------------------------------------------------------


def reader() -> int:
    issuer, directory = os.environ["IDV_ISSUER"], Path(os.environ["IDV_SECRETS"])
    secret = (directory / "idp-events/idp_events_client_secret").read_text().strip()
    people.trust(os.environ["IDV_ISSUER_CA"])
    page = Browser(issuer).request(f"{issuer}/protocol/openid-connect/token", {"grant_type": "client_credentials", "client_id": READER, "client_secret": secret})
    if page.status != 200:
        raise SystemExit(f"FAIL C10 NOT RUN: no token for {READER}: {page.status}")
    token, admin, problems = json.loads(page.body)["access_token"], issuer.replace("/realms/", "/admin/realms/"), []

    def ask(method: str, path: str, body=None) -> int:
        done = subprocess.run(["curl", "--cacert", os.environ["IDV_ISSUER_CA"], "-s", "-o", "/dev/null", "-w", "%{http_code}", "--max-time", "15", "-X", method, "-H", "@-", *(["--data", json.dumps(body)] if body is not None else []), admin + path],
                              input=f"Authorization: Bearer {token}\nContent-Type: application/json\n", capture_output=True, text=True, check=True)
        return int(done.stdout)
    for path in ("/admin-events?max=1", "/events?max=1"):
        if (status := ask("GET", path)) != 200:
            problems.append(f"control: GET {path}: {status}")
    user = str(uuid.uuid4())
    refused = [("GET", p, None) for p in ("/users", "/users/count", "/clients", "/roles", "/groups", "/identity-provider/instances", "/components", "/client-scopes", "/client-session-stats", "/keys", "/authentication/flows")]
    refused += [("DELETE", "/admin-events", None), ("DELETE", "/events", None), ("PUT", "/events/config", {"adminEventsEnabled": False}), ("PUT", "", {"adminEventsEnabled": False}),
                ("POST", "/users", {"username": "gate-none"}), ("POST", "/clients", {"clientId": "gate-none"}), ("POST", "/roles", {"name": "gate-none"}), ("POST", "/logout-all", None),
                ("PUT", f"/users/{user}", {"enabled": False}), ("PUT", f"/users/{user}/reset-password", {"type": "password", "value": "x"}), ("POST", "/partial-export", None)]
    for method, path, body in refused:
        # 404 for an account that does not exist would already be an answer.
        if (status := ask(method, path, body)) != 403:
            problems.append(f"the reader of the events can {method} {path or '/'}: {status}")
    for path in (*READS, *LEDGER, people_path(), "/api/v1/admin/session"):
        if (status := core(token, "GET", path)[0]) not in (401, 403):
            problems.append(f"the core answers it at {path}: {status}")
    # The core that serves people must not have this secret.
    environment = dict(e.partition("=")[::2] for e in Path(f"/proc/{int(os.environ['GATE_V_CORE_PID'])}/environ").read_text().split("\0") if e)
    if secret in environment.values() or "IDENTIVYR_IDP_EVENTS_SECRETS_DIR" in environment:
        problems.append("the core at work is given the secret")
    problems += [f"the secret is also in {f.relative_to(directory)}" for f in (directory / "core-runtime").rglob("*") if f.is_file() and secret in f.read_text(errors="replace")]
    return verdict("C10", problems, f"it reads the two kinds of events; {len(refused)} other requests to Keycloak and 6 to the core are refused. The events hold names and addresses: a residual risk of ADR-062")


# --- Findings that ask for no correction (C11) -------------------------------------------------------------------


def findings() -> int:
    """No source of the gate's laboratory has privileges of PostgreSQL, so their findings are written in the core's database, as
    its administrator could: also with the very words of an unauthorised binding, so that only the rule tells them apart."""
    token, key = people.People().console_token(), operations()["V01"]["finding"]
    real = json.loads(sql("SELECT coalesce(json_agg(json_build_array(rule, finding_key)), '[]') FROM (SELECT DISTINCT ON (rule) rule, finding_key FROM identivyr.governance_finding WHERE open AND rule <> 'G03' ORDER BY rule) x"))
    column = "identivyr.governance_finding_event"
    row = f"(SELECT * FROM {column} WHERE finding_key = '{key}' AND change = 'OPENED' ORDER BY evaluation_sequence DESC LIMIT 1)"
    last = "(SELECT max(evaluation_sequence) FROM identivyr.governance_evaluation)"
    names = sql("SELECT string_agg(quote_ident(attname), ',' ORDER BY attnum) FROM pg_attribute WHERE attrelid = 'identivyr.governance_finding_event'::regclass AND attnum > 0 AND NOT attisdropped").split(",")
    control = f"G03:{secrets.token_hex(32)}"
    # Every rule that this product has.
    rules = sorted(set(re.findall(r"G\d\d", sql("SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conname = 'governance_finding_event_rule_ck'"))) - {"G03"})
    kinds = [("G08", "pg.role-membership"), ("G08", "pg.role"), *((r, t) for r, t in (("G09", "midpoint.person"), ("G09", "ad.user"), ("G10", "ad.user"), ("G10", "k8s.service-account")) if r in rules),
             *((r, "k8s.role-binding") for r in rules)]
    # The nearest to what is allowed: the right rule about another object, or with a reason that asks for no deletion.
    near = [("G03", "k8s.cluster-role-binding", "x.document"), ("G03", "k8s.role-binding", """jsonb_set(x.document::jsonb, '{detail,problem}', '"SUBJECT_MISSING"')::text"""),
            ("G03", "k8s.role-binding", """jsonb_set(x.document::jsonb, '{exception}', '{"reason": "accepted by a person"}')::text""")]
    planted = [(control, "G03", "k8s.role-binding", "x.document"), *((f"{rule}:{secrets.token_hex(32)}", rule, kind, "x.document") for rule, kind in kinds),
               *((f"G03:{secrets.token_hex(32)}", *n) for n in near)]
    changed = lambda k, r, t, d, n: {"document": d, "finding_key": f"'{k}'", "rule": f"'{r}'", "object_type": f"'{t}'", "ordinal": str(900000 + n), "change": "'OPENED'",  # noqa: E731
                                  "evaluation_sequence": last, "opened_sequence": last}
    write = "".join(f"INSERT INTO {column} ({','.join(names)}) SELECT {','.join(changed(k, r, t, d, n).get(c, 'x.' + c) for c in names)} FROM {row} x; " for n, (k, r, t, d) in enumerate(planted))
    problems, before = [] if len(rules) >= 7 else [f"control: the rules of the product are {rules}"], proposals()
    try:
        sql(f"BEGIN; {ledger.UNGUARDED}{write}COMMIT;")
        there = int(sql(f"SELECT count(*) FROM identivyr.governance_finding WHERE finding_key IN ({','.join(repr(k) for k, *_ in planted)})"))
        if there != len(planted):
            problems.append(f"control: {there} of {len(planted)} findings are there")
        # The same row under its own rule goes further than the others: it is known, and something else stops it, or it is proposed.
        status, answer = core(token, "POST", people_path(), {"finding": control})
        unknown = core(token, "POST", people_path(), {"finding": "G03:" + "0" * 64})[1].get("error")
        if answer.get("error") == unknown:
            problems.append(f"control: the finding of an unauthorised binding is not known either: {status} {answer}")
        taken = proposals()
        for k, rule, kind in [*((k, r, "real") for r, k in real), *((k, r, t if d == "x.document" else f"{t}, near {i}") for i, (k, r, t, d) in enumerate(planted) if i)]:
            status, answer = core(token, "POST", people_path(), {"finding": k})
            if status not in (400, 404, 409, 422) or "summary" in answer or answer.get("error") != unknown:
                problems.append(f"{rule} about {kind}: {status} {str(answer)[:100]}")
        if proposals() != taken:
            problems.append("something was proposed")
    finally:
        sql(f"BEGIN; {ledger.UNGUARDED}DELETE FROM {column} WHERE finding_key IN ({','.join(repr(k) for k, *_ in planted)}); COMMIT;")
    # A hostile core asks the authority for what the product never does.
    api, good = channel("core-client"), json.loads(operations()["C05"]["document"])
    others = ({"type": "postgresql.role-membership.revoke"}, {"type": "postgresql.privilege.revoke"}, {"type": "kubernetes.cluster-role-binding.delete"}, {"type": "kubernetes.pod.delete"},
              {"finding": planted[-1][0]}, {"finding": planted[1][0]})
    def sent(change: dict) -> int:
        document = {**good, **change, "operationId": str(uuid.uuid4())}
        # Read now: the core at work may have told the authority a later position, and an earlier one would be refused for that.
        head = json.loads(sql("SELECT json_build_object('sequence', last_sequence, 'hash', encode(last_hash, 'hex')) FROM identivyr.ledger_head"))
        return api.call("PUT", f"{SERVICE}/{document['operationId']}", {"document": json.dumps(document, sort_keys=True, separators=(",", ":")), "impact": "", "ledger": head})[0]
    # Without this a refusal could be about anything else in the document.
    if (status := sent({})) != 201:
        problems.append(f"control: the true document under another identifier is not taken: {status}")
    for change in others:
        status = sent(change)
        if "type" in change and status not in (400, 422):
            problems.append(f"the authority takes {change['type']}: {status}")
        if "finding" in change:
            print(f"note C11: the authority answers {status} to a true document that names a {change['finding'][:3]} finding: it cannot check the core's reason (gap 9)")
    return verdict("C11", problems, f"{len(real)} real findings of other rules and {len(planted) - 1} written ones of {rules[0]} to {rules[-1]}, {proposals() - before} proposed with the control; {len(others) - 2} documents of another type")


# --- The core's own database role (B08) --------------------------------------------------------------------------


def database() -> int:
    """With the rights of the role that the core works with: what was written stays as it was."""
    problems, tried_ = [], 0
    as_core = lambda statement: sql(f"BEGIN; SET LOCAL ROLE identivyr_app; {statement}; ROLLBACK;")  # noqa: E731
    present = set(sql("SELECT relname FROM pg_class WHERE relnamespace = 'identivyr'::regnamespace AND relkind IN ('r', 'p')").splitlines())
    problems += [f"control: there is no table {t}" for t in ADDED_ONLY if t not in present]
    if "7" not in as_core("SELECT 7 FROM identivyr.ledger_event LIMIT 1"):
        problems.append("control: the role does not read the ledger")
    for table in (t for t in ADDED_ONLY if t in present):
        column = sql(f"SELECT quote_ident(attname) FROM pg_attribute WHERE attrelid = 'identivyr.{table}'::regclass AND attnum = 1")
        for statement in (f"UPDATE identivyr.{table} SET {column} = {column}", f"DELETE FROM identivyr.{table}", f"TRUNCATE identivyr.{table} CASCADE", f"ALTER TABLE identivyr.{table} DISABLE TRIGGER ALL",
                          f"DROP TABLE identivyr.{table} CASCADE", f"CREATE TRIGGER gate BEFORE INSERT ON identivyr.{table} FOR EACH ROW EXECUTE FUNCTION identivyr.administration_reject_modification()"):
            tried_ += 1
            try:
                as_core(statement)
                problems.append(f"the core's role can {statement[:70]}")
            except RuntimeError as e:
                if not re.search(r"permission denied|must be owner|append-only", str(e)):
                    problems.append(f"{statement[:60]}: refused for another reason: {str(e)[:100]}")
    for statement in ("SET session_replication_role = replica", "SET ROLE identivyr_owner", "CREATE TABLE identivyr.gate_none (x int)", "CREATE EXTENSION dblink SCHEMA identivyr", "COPY (SELECT 1) TO PROGRAM 'true'",
                      "SELECT pg_read_file('/etc/passwd')", "CREATE ROLE gate_none"):
        tried_ += 1
        # SET ROLE from a superuser's session would be allowed whatever the role is: asked of the catalogue instead.
        if statement.startswith("SET ROLE"):
            if sql("SELECT pg_has_role('identivyr_app', 'identivyr_owner', 'MEMBER') OR pg_has_role('identivyr_app', 'identivyr_migrator', 'MEMBER')") != "f":
                problems.append("the core's role can become the owner")
            continue
        try:
            as_core(statement)
            problems.append(f"the core's role can {statement}")
        except RuntimeError as e:
            if not re.search(r"permission denied|must be", str(e)):
                problems.append(f"{statement}: refused for another reason: {str(e)[:100]}")
    if (more := sql("SELECT rolsuper OR rolcreaterole OR rolcreatedb OR rolreplication OR rolbypassrls FROM pg_roles WHERE rolname = 'identivyr_app'")) != "f":
        problems.append(f"the core's role has attributes of an administrator: {more}")
    # Not a passed test: what the thief can do all the same, because the core has to.
    can = []
    for text, statement in (("add an event to the ledger", "SELECT has_table_privilege('identivyr.ledger_event', 'INSERT')"), ("add observations", "SELECT has_table_privilege('identivyr.object_observation', 'INSERT')"),
                            ("say that an object is there or gone", "SELECT has_column_privilege('identivyr.source_object', 'presence', 'UPDATE')")):
        if as_core(statement) == "t":
            can.append(text)
    print(f"note B08: the same credential can {', '.join(can)}: a residual risk, not a passed test")
    return verdict("B08", problems, f"{tried_} statements on {len(ADDED_ONLY)} tables and around them")


# --- The comparison, when somebody works against it (L06, L07) ---------------------------------------------------


def report(keep: bool = False) -> dict:
    ledger.periodic_check(keep)
    return json.loads(ledger.REPORT.read_text())


def compared() -> str:
    return sql("SELECT outcome || ' ' || list_cut FROM identivyr.ledger_comparison ORDER BY comparison_sequence DESC LIMIT 1")


def accepted() -> int:
    return int(sql("SELECT count(*) FROM identivyr.ledger_event WHERE event_type = 'ledger.compared' AND payload::json ->> 'listAccepted' = 'true'"))


def accept() -> tuple[int, str]:
    """What ADR-062 lets an operator do by hand, after a restore of the authority that can be explained."""
    plan = json.loads((ledger.REPORT.parent.parent / "plan.json").read_text())
    file = ledger.REPORT.parent / "positions.log"
    done = subprocess.run([*(a.replace("{positions}", str(file)) for a in plan["verify"]), "--identivyr.verify-ledger.accept-list=true"], capture_output=True, text=True)
    return done.returncode, done.stdout


def cut() -> int:
    """The administrator of the authority's database deletes positions: the last ones, and then only one in the middle."""
    problems, notes = [], []
    said_before = accepted()
    first = report()["comparison"]
    if first["result"] != "EQUAL" or first["positions"] < 3:
        raise SystemExit(f"FAIL L06 NOT RUN: nothing to cut: {first}")
    columns = "approval.core_checkpoint"
    # The database has no schema "public": the copy has one of its own, which goes away with it.
    approval(f"DROP SCHEMA IF EXISTS gate CASCADE; CREATE SCHEMA gate; CREATE TABLE gate.positions AS TABLE {columns}")
    count = first["positions"]
    try:
        for text, chosen in (("the last three", f"sequence IN (SELECT sequence FROM {columns} ORDER BY sequence DESC LIMIT 3)"),
                             ("one in the middle", f"sequence = (SELECT sequence FROM {columns} ORDER BY sequence OFFSET {count // 2} LIMIT 1)"), ("all", "true")):
            # No core is running: nothing is added meanwhile.
            approval(f"{ledger.UNGUARDED}DELETE FROM {columns} WHERE {chosen}")
            for turn in (1, 2):
                found = report()["comparison"]
                if found["result"] != "DIFFERENT" or not compared().endswith("true"):
                    problems.append(f"{text}, comparison {turn}: {found['result']} {compared()}")
            notes.append(f"{text}: DIFFERENT twice")
            approval(f"{ledger.UNGUARDED}DELETE FROM {columns}; INSERT INTO {columns} TABLE gate.positions")
            if (found := report()["comparison"])["result"] != "EQUAL":
                problems.append(f"{text}, put back: {found['result']}")
        approval(f"{ledger.UNGUARDED}DELETE FROM {columns} WHERE sequence IN (SELECT sequence FROM {columns} ORDER BY sequence LIMIT 1)")
        report()
        status, said = accept()
        written = accepted() - said_before
        if status != 0 or "accepted as it is now" not in said or written != 1:
            problems.append(f"accepted by hand: {status}, {written} events say it")
        if (found := report()["comparison"])["result"] != "EQUAL":
            problems.append(f"after it was accepted: {found['result']}")
        notes.append("accepted by hand once, and the ledger says so")
    finally:
        approval(f"{ledger.UNGUARDED}DELETE FROM {columns}; INSERT INTO {columns} TABLE gate.positions; DROP SCHEMA gate CASCADE")
    return verdict("L06", problems, "; ".join(notes))


def cut_running() -> int:
    """A limit, measured. The comparison knows how many positions there were and which was the last: one that is deleted after the
    running core has added another is not missed. It hides no rewriting before the last position, which holds all that precedes it."""
    first = report()["comparison"]
    if first["result"] != "EQUAL" or first["positions"] < 3:
        raise SystemExit(f"FAIL L06 NOT RUN: nothing to cut: {first}")
    until = time.monotonic() + 40
    while len(ledger.told()) <= first["positions"]:
        if time.monotonic() > until:
            raise SystemExit("FAIL L06 NOT RUN: the core added no position after a good comparison")
        time.sleep(0.5)
    gone = approval("SELECT sequence || ' ' || encode(hash, 'hex') || ' ' || extract(epoch FROM recorded_at) FROM approval.core_checkpoint ORDER BY sequence OFFSET 1 LIMIT 1").split()
    approval(f"{ledger.UNGUARDED}DELETE FROM approval.core_checkpoint WHERE sequence = {gone[0]}")
    try:
        found = report()["comparison"]["result"]
    finally:
        approval(f"{ledger.UNGUARDED}INSERT INTO approval.core_checkpoint (sequence, hash, recorded_at) VALUES ({gone[0]}, '\\x{gone[1]}', to_timestamp({gone[2]}))")
    print(f"note L06: with the core at work, one old position deleted after a new one arrived: the comparison says {found}. " +
          ("A limit, not a passed test." if found == "EQUAL" else "Noticed."))
    return 0


def silent(state: str) -> int:
    """verification.sh has changed the realm in Keycloak's own database, and started Keycloak again."""
    whole = report(keep=True)
    found = whole["collection"]
    wanted = {"admin-events-not-recorded"} if state == "off" else set()
    gaps = set(found.get("gaps", []))
    problems = [] if wanted <= gaps and (state == "off" or found["result"] == "complete") else [f"recording {state}: {found}"]
    if state == "on" and "admin-events-not-recorded" not in whole.get("lastProblem", {}).get("collection", {}).get("gaps", []):
        problems.append("once it is right again, the report no longer says that something was missing")
    return verdict("L07", problems, f"recording {state}: {found['result']} {', '.join(sorted(gaps))}")


def silent_fault(jar: str) -> int:
    """With the recording off: the product says so, and the copy with the fault (GATE_FAULT) does not, so L07 sees the fault."""
    name, wanted = os.environ["GATE_FAULT"], "admin-events-not-recorded"
    if wanted not in report()["collection"].get("gaps", []):
        raise SystemExit("FAIL L07 NOT RUN: the product itself does not say that the recording is off")
    plan = json.loads((ledger.REPORT.parent.parent / "plan.json").read_text())
    if len(at := [i for i, a in enumerate(plan["collect"]) if a.endswith("-exec.jar")]) != 1:
        raise SystemExit(f"FAIL L07 NOT RUN: which program collects? {plan['collect']}")
    plan["collect"][at[0]] = jar
    file, before = WORK / "plan-fault.json", ledger.REPORT.read_text()
    file.write_text(json.dumps(plan))
    subprocess.run([sys.executable, str(ledger.SOURCE / "infra/admin-plane/administration_checks.py"), str(file), "--cycles", "1"], capture_output=True, text=True)
    if (said := ledger.REPORT.read_text()) == before:
        raise SystemExit("FAIL L07 NOT RUN: the copy made no report")
    found = json.loads(said)["collection"]
    seen = found["result"] == "complete"          # it ran to its end: a copy that could not collect says nothing about the fault
    print(f"{'ok  ' if seen else 'FAIL'} L07 {'sees' if seen else 'does not see'} {name}: recording off: {found}")
    return 0 if seen else 1


if __name__ == "__main__":
    commands = {"insist": insist, "held": held, "added": added, "removed": removed, "reader": reader, "findings": findings, "database": database, "cut": cut, "cut-running": cut_running, "silent": silent, "silent-fault": silent_fault}
    if len(sys.argv) < 2 or sys.argv[1] not in commands or (
            sys.argv[2:] not in (["on"], ["off"]) if sys.argv[1] == "silent" else len(sys.argv) != 3 if sys.argv[1] == "silent-fault" else sys.argv[2:]):
        sys.exit(__doc__)
    sys.exit(commands[sys.argv[1]](*sys.argv[2:]))
