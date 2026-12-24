#!/usr/bin/env python3
"""Checks the recorded governance findings of the lab (M3-B) against the scenario's evaluation manifest.

  governance_check.py MANIFEST STATE LABEL [--closed RULE/TYPE/NAMESPACE/NAME=CHANGE]... [--not-verifiable [RULE/]SOURCE]
                      [--unproven-absence RULE/TYPE/NAMESPACE/NAME]...

MANIFEST is evaluation.json of ``export-governance-lab`` (ground truth, by name). STATE is the lab's dump of the platform:
``findings`` (current state, with the name of the object as last observed) and ``evaluation`` (the last one). Every
violation of the manifest must be an open finding shown by the last evaluation, and nothing else may be one, except:
``--closed`` names violations that were corrected and how they must have closed; ``--not-verifiable`` names a source
whose last discovery failed, or one rule on a source whose evidence is not enough for that rule: its findings must still
be open, none of them may be confirmed or closed, and for G04 the control must say that it is not evaluable.
``--unproven-absence`` names a deleted object, its finding already closed, after a run that was not complete as a whole:
such a run cannot renew the absence, so that very object must be not evaluable, beside those of the manifest.
Exit status 0 only if there is no difference.
"""

import argparse
import json
import sys
from collections import Counter
from pathlib import Path


def key(rule, kind, namespace, name):
    return "/".join((rule, kind, namespace or "", name or "?"))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("manifest", type=Path)
    parser.add_argument("state", type=Path)
    parser.add_argument("label")
    parser.add_argument("--closed", action="append", default=[])
    parser.add_argument("--not-verifiable", default="")
    parser.add_argument("--unproven-absence", action="append", default=[])
    args = parser.parse_args()
    manifest = json.loads(args.manifest.read_text(encoding="utf-8"))
    state = json.loads(args.state.read_text(encoding="utf-8"))
    closed = dict(c.rsplit("=", 1) for c in args.closed)
    last = state["evaluation"]["sequence"]
    problems = []
    weak_rule, weak_source = args.not_verifiable.rpartition("/")[::2]

    expected = {key(v["rule"], v["type"], v["namespace"], v["name"]) for v in manifest["violations"]}
    unknown = set(closed) - expected
    if unknown:
        problems.append(f"--closed names what is not in the manifest: {sorted(unknown)}")
    objects = [f for f in state["findings"] if f["rule"] != "G05"]
    # An object recreated under the same name is another object: the state of a name is that of its last finding.
    newest = {}
    for f in sorted(objects, key=lambda f: f["sequence"]):
        newest[key(f["rule"], f["type"], f["namespace"], f["name"])] = f
    shown = {k for k, f in newest.items() if f["open"]}
    wanted = expected - set(closed)
    problems += [f"false positive: {k}" for k in sorted(shown - wanted)]
    problems += [f"missed: {k}" for k in sorted(wanted - shown)]
    for k in sorted(shown & wanted):
        f = newest[k]
        weak = f["source"] == weak_source and weak_rule in ("", f["rule"])
        if f["sequence"] != last or (f["change"] == "NOT_VERIFIABLE") != weak:
            problems.append(f"{k}: {f['change']} in evaluation {f['sequence']}, not {'NOT_VERIFIABLE' if weak else 'shown'} in {last}")
    for k, change in sorted(closed.items()):
        if k not in newest or newest[k]["change"] != change:
            problems.append(f"{k}: not {change} but {newest[k]['change'] if k in newest else 'never found'}")
        elif not newest[k]["proof_run"]:
            problems.append(f"{k}: closed without the run that proves it")

    counts = Counter()
    for a in state["evaluation"]["document"]["assessments"]:
        counts[a["rule"], a["outcome"]] += a["count"]
    controls = {(f["name"], f["source"]) for f in state["findings"] if f["rule"] == "G05" and f["open"]}
    undecidable = Counter(v["rule"] for v in manifest["not_evaluable"])
    for k in args.unproven_absence:
        undecidable[k.split("/")[0]] += 1
        item = {"rule": k.split("/")[0], "source": newest[k]["source"], "nativeId": newest[k]["object"]} if k in closed and k in newest else None
        if item is None or not any({"rule": n["rule"], "source": n["object"]["source"], "nativeId": n["object"]["nativeId"]} == item
                                   and "absence-not-established" in {r["code"] for r in n["reasons"]}
                                   for n in state["evaluation"]["document"]["notEvaluable"]):
            problems.append(f"{k}: its absence is not reported as unproven")
    if not weak_source or weak_rule:
        if counts["G01", "NOT_EVALUABLE"] != undecidable["G01"]:
            problems.append(f"G01 not evaluable: {counts['G01', 'NOT_EVALUABLE']}, not {undecidable['G01']}")
        if undecidable["G01"] and "G01" not in {c for c, _ in controls}:
            problems.append("no finding says that G01 is not evaluable for some accounts")
        for rule in ("G02", "G03"):
            if counts[rule, "NOT_EVALUABLE"]:
                problems.append(f"{rule} is not evaluable for {counts[rule, 'NOT_EVALUABLE']} object(s)")
    if any(v["rule"] == "G04" for v in manifest["violations"]):
        blind = weak_rule == "G04"
        if bool(counts["G04", "NOT_EVALUABLE"]) != blind or ("G04" in {c for c, _ in controls}) != blind:
            problems.append(f"G04: {counts['G04', 'NOT_EVALUABLE']} not evaluable, control {'' if blind else 'not '}expected to say so")

    print(f"{args.label}: evaluation {last}, {len(shown)} open finding(s) about objects ({len(wanted)} expected), "
          f"{len(closed)} closed, controls not fully evaluable: {', '.join(sorted('/'.join(c) for c in controls)) or 'none'}")
    for problem in problems:
        print(f"DIFFERENCE {problem}")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
