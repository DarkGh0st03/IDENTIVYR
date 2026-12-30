#!/usr/bin/env python3
"""FR-046: does the comparison of the access API with real servers notice an error between the evaluators and HTTP? Laboratory only.

  row_answers_faults.py SAMPLES OUT [NAME...]     SAMPLES is what "privileges.sh row-answers" wrote; OUT gets one line of JSON for each fault

Each fault changes a copy of one source file, and the core with it is asked what the servers did. The first changes nothing: there no answer may be
wrong. The servers are not needed: what they did is in SAMPLES. The code has to be compiled already (any other call of privileges.sh).
"""
import json
import os
import pathlib
import subprocess
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1] / "m2-validation"))
import faults  # noqa: E402

LISTED = {name: (faults.BACKEND / file, old, new) for name, file, old, new, _ in faults.module(faults.REPOSITORY / "tools/mutation/fr_046_rows.py").M}
MUTATIONS = faults.module(HERE / "mutations.py")
MISTAKES = {name: (faults.ACCESS / file, old, new) for name, file, old, new in (*MUTATIONS.MISTAKES, *MUTATIONS.OTHERS)}
DOMAIN, ANSWER, DOCUMENTS = (faults.CORE / f for f in ("PostgresqlRowsDomain.java", "RowAnswer.java", "AccessDocuments.java"))
SAID = "answer.causes().stream()"

# Of the author's list, those that what a server does can show. The others are about refusals, the work limit, times and the schema.
FAULTS = [(n, LISTED[n]) for n in (
    "assumption-ignored", "assumption-made-up", "assumptions-swapped", "assumption-untold", "always-read", "update-and-delete-swapped", "layers-swapped", "first-layer-twice",
    "outcome-of-the-privileges", "condition-untold", "definitive-when-decided", "causes-untold", "one-cause-untold", "privilege-on-the-relation", "privileges-reversed",
    "privilege-of-the-layer", "causes-of-the-evaluator", "settings-limit-untold", "limits-untold")]
FAULTS += [
    ("another-role", (DOMAIN, 'new EntityRef(source, "pg.role", role)', 'new EntityRef(source, "pg.role", "10")')),
    ("insert-and-update-swapped", (DOMAIN, 'new Action((String) request.get("command"))',
                                   'new Action(request.get("command").equals("UPDATE_ROWS") ? "INSERT_ROWS" : request.get("command").equals("INSERT_ROWS") ? "UPDATE_ROWS" : (String) request.get("command"))')),
    ("denied-is-unknown", (DOCUMENTS, 'out.put("outcome", all.outcome().name());', 'out.put("outcome", all.outcome() == AccessResult.Outcome.DENIED ? "UNKNOWN" : all.outcome().name());')),
    ("unknown-is-denied", (DOCUMENTS, 'out.put("outcome", all.outcome().name());', 'out.put("outcome", all.outcome() == AccessResult.Outcome.UNKNOWN ? "DENIED" : all.outcome().name());')),
    ("policy-cause-untold", (DOCUMENTS, SAID, SAID + '.filter(c -> !c.code().startsWith("no-policy"))')),
    ("login-causes-untold", (DOCUMENTS, SAID, SAID + '.filter(c -> !c.code().startsWith("role-"))')),
    ("expiry-untold", (DOCUMENTS, SAID, SAID + '.filter(c -> !c.code().equals("password-expired"))')),
    ("role-settings-untold", (DOCUMENTS, 'out.put("reasons", r.reasons().stream().map(AccessDocuments::reason).toList());\n    }\n\n    /** What can be asked now.',
                                  'out.put("reasons", r.reasons().stream().filter(x -> !x.code().equals("role-settings-not-observed")).map(AccessDocuments::reason).toList());\n    }\n\n    /** What can be asked now.')),
]
# Errors of the evaluators, seen from outside.
FAULTS += [("evaluator: " + n, MISTAKES[n]) for n in ("bypass-ignored", "force-ignored", "owner-subject-to-rls", "policy-role-ignored", "policy-command-ignored", "login-ignored",
                                                       "connection-limit-ignored", "schema-not-required", "column-is-table",
                                                       "settings: not considered", "settings: privileges on columns", "settings: SET FALSE", "settings: what the other role inherits",
                                                       "settings: another privilege on columns", "settings: CONNECT comes before", "settings: the login comes before",
                                                       "settings: one part is enough", "settings: USAGE", "settings: row security", "settings: layers that do not deny",
                                                       "settings: causes of an UNKNOWN")]


def main():
    samples, out, only = pathlib.Path(sys.argv[1]).resolve(), pathlib.Path(sys.argv[2]), sys.argv[3:]
    cp = os.pathsep.join([str(faults.BACKEND / "modules/access/target/classes"), str(faults.BACKEND / "apps/core-app/target/classes"),
                          (faults.BACKEND / "apps/core-app/target/privileges-classpath.txt").read_text().strip()])
    good = True
    for name, edit in [("nothing", None), *FAULTS]:
        if only and name not in only:
            continue
        with tempfile.TemporaryDirectory() as d:
            d = pathlib.Path(d)
            faults.build([edit] if edit else [], "", d / "classes", cp)
            report = d / "report.tsv"
            r = subprocess.run([str(HERE / "privileges.sh"), "row-answers-ask", str(samples), str(report)], capture_output=True, text=True,
                               env={**os.environ, "IDV_PG_CLASSES": str(d / "classes"), "IDV_PG_STOP": "yes"})
            lines = [line.split("\t", 1) for line in report.read_text(encoding="utf-8").splitlines()] if report.exists() else []
            counts = {k: int(v) for k, v in lines if v.isdigit()}
            if r.returncode not in (0, 1) or not counts.get("questions") or (r.returncode == 0) != (not counts.get("WRONG")):
                raise SystemExit(f"{name}: no result\n{r.stdout[-1500:]}\n{r.stderr[-3000:]}")
        found = {"fault": name, "noticed": bool(counts.get("WRONG")), "expected": bool(edit), "questions": counts["questions"],
                 "how": sorted(k.removeprefix("WRONG, ") for k in counts if k.startswith("WRONG, "))}
        good &= found["noticed"] == found["expected"]
        with out.open("a", encoding="utf-8", newline="\n") as f:
            f.write(json.dumps(found) + "\n")
        print(json.dumps(found), flush=True)
    return 0 if good else 1


if __name__ == "__main__":
    sys.exit(main())
