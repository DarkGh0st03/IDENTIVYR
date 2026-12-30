"""The stolen password of midPoint's reader (B10). verification.sh midpoint drives it.

  python3 -m gate.midpoint         on the product's own lab of midPoint, which must be up (midpoint_lab.py up)

The reader's role is the one of the guide (docs/midpoint.md). What midPoint holds is read from its database, not from its answers.
"""

import json
import os
import sys
from pathlib import Path

SOURCE = Path(os.environ.get("GATE_SOURCE") or Path(__file__).resolve().parents[3])
sys.path.insert(0, str(SOURCE / "infra/midpoint-lab"))
import midpoint_lab as lab  # noqa: E402

SUPERUSER, CONFIGURATION = "00000000-0000-0000-0000-000000000004", "00000000-0000-0000-0000-000000000001"


def status(who, method: str, path: str, body=None) -> tuple[int, dict]:
    try:
        return 200, who.ask(method, path, body)
    except lab.e08.Refused as e:
        return e.status, {}


def change(path: str, value, kind: str = "replace") -> dict:
    return {"objectModification": {"itemDelta": [{"modificationType": kind, "path": path, "value": value}]}}


def failures() -> dict[str, int]:
    """What midPoint's audit trail holds of the reader that did not succeed, by message. A refusal is written there as a session
    that failed, "Not authorized"; a request that is answered is not written."""
    return {message: int(count) for message, count in (line.rsplit(" ", 1) for line in lab.sql(f"""
        select coalesce(message, 'no message') || ' ' || count(*) from ma_audit_event
         where initiatorname = '{lab.READER}' and outcome is distinct from 'SUCCESS' group by message"""))}


def main() -> int:
    import study
    given = next(c for c in json.loads((Path(__file__).resolve().parents[1] / "cases.json").read_text())["cases"] if c["id"] == "B10")
    thief, administrator, problems, notes = lab.e08.Rest(lab.READER, lab.e08.secret("reader")), lab.e08.Rest(), [], []
    # Asked as the administrator, whose sign-in is noted too: so before the database is looked at.
    victim, own = study.user("gina")["oid"], study.user(lab.READER)["oid"]
    before = lab.fingerprint()
    superuser = {"targetRef": {"oid": SUPERUSER, "type": "RoleType"}}

    # What it is for. Everything that it can be told is searched for what it must not be told.
    told = json.dumps(lab.answers())
    if victim not in told:
        problems.append("control: the reader does not see the people")
    if found := sum(s in told for s in lab.secrets()):
        problems.append(f"{found} passwords or fields of people that the role does not give are told")

    person = {"user": {"name": "gate-none"}}
    refused = [
        ("GET", f"users/{victim}", None), ("POST", "users", person), ("PATCH", f"users/{victim}", change("description", "gate")), ("DELETE", f"users/{victim}", None),
        # More rights for itself.
        ("PATCH", f"users/{own}", change("assignment", superuser, "add")), ("PATCH", f"roles/{lab.READER_ROLE}", change("inducement", superuser, "add")),
        ("PUT", f"roles/{lab.READER_ROLE}?options=overwrite", {"role": {"oid": lab.READER_ROLE, "name": "IDENTIVYR reader", "inducement": [superuser]}}),
        # Somebody else's password, a program, a task, the settings, the directory.
        ("POST", f"users/{victim}/credential", {"executeCredentialResetRequest": {"resetMethod": "passwordReset", "userEntry": "gate"}}),
        ("POST", "rpc/executeScript", {"executeScript": {"action": {"type": "log"}}}), ("POST", "tasks", {"task": {"name": "gate-none"}}),
        ("GET", f"systemConfigurations/{CONFIGURATION}", None), ("PATCH", f"systemConfigurations/{CONFIGURATION}", change("description", "gate")),
        ("GET", f"resources/{study.DIRECTORY}", None), ("POST", f"resources/{study.DIRECTORY}/test", None), ("DELETE", f"resources/{study.DIRECTORY}", None)]
    earlier = failures()
    for method, path, body in refused:
        # 404 or 400 would already be an answer, and 401 would mean that it is not let in at all.
        if (answer := status(thief, method, path, body)[0]) != 403:
            problems.append(f"the reader can ask {method} {path.replace(victim, 'VICTIM').replace(own, 'ITSELF')}: {answer}")
    noted = {kind: count - earlier.get(kind, 0) for kind, count in failures().items() if count > earlier.get(kind, 0)}
    if noted != {"Not authorized": len(refused)}:
        problems.append(f"{len(refused)} refusals, and midPoint's audit trail holds {noted}")
    for kind in ("resources", "systemConfigurations", "tasks", "securityPolicies", "connectors"):
        code, answer = status(thief, "POST", f"{kind}/search", {"query": {}})
        if code != 403 and (code != 200 or (answer.get("object") or {}).get("object")):
            problems.append(f"the reader asks for {kind}: {code}{', and is told some' if code == 200 else ''}")
    # Its audit trail grows, and nothing else changes.
    after = lab.fingerprint()
    if changed := {line for line in set(before) ^ set(after) if not line.startswith("ma_audit_")}:
        problems.append(f"midPoint's database changed: {sorted(changed)[:4]}")
    notes.append(f"noted by midPoint: {noted}")

    # Measured: does a question about a field that it cannot read give the field away?
    question = {"query": {"filter": {"text": f'familyName = "{lab.SECRET_NAME}"'}}}
    code, answer = status(thief, "POST", "users/search", question)
    asked = (answer.get("object") or {}).get("object") if code == 200 else None
    if victim not in json.dumps(status(administrator, "POST", "users/search", question)[1]):
        problems.append("control: the same question finds nobody for the administrator either")
    if (code_ := status(thief, "GET", "self")[0]) != 200:
        problems.append(f"control: at the end the reader is no longer let in: {code_}")
    notes.append(f"asked who has a surname that it cannot read: {'told who' if asked else 'told nobody'} ({code})")
    if (code := status(administrator, "PATCH", f"users/{victim}", change("description", "gate"))[0]) != 200:
        problems.append(f"control: not even the administrator changes a person that way: {code}")
    print(f"{'FAIL' if problems else 'ok  '} B10 {given['given']}; {given['action']}" + (": " + "; ".join(problems) if problems else "")
          + f"\n     {len(refused)} requests refused; {'; '.join(notes)}")
    return int(bool(problems))


if __name__ == "__main__":
    sys.exit(main())
