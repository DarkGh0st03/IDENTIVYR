#!/usr/bin/env python3
"""IDENTIVYR M1.4c lab: judges the separate adversarial identity validation (C-61, a unique spoof).

    identity_adversarial.py COMPARISON AD_EVALUATION [--hr-source KEY]

COMPARISON is the output of ``identity_evaluation.py --adversarial`` for an evaluation of the directory
after the lab added the manifest's adversarial accounts; AD_EVALUATION is the evaluation manifest. The
comparison is not altered or filtered here: the comparator reports the spoof's confirmation as a false
definitive association (its ordinary failure), and this harness checks that the comparison reports the
exact experiment the manifest describes, and nothing else:

  * every adversarial case of the manifest was evaluated, with the manifest's expected outcome;
  * a case whose expected finding is a false *definitive* association must be a definitive current
    association: ``CONFIRMED`` x ``CONTEMPORARY`` with ``definitiveCurrent`` true;
  * its association names the identity of the employee number the fixture asserts
    (``claimed_employee_number``, independent fixture evidence, never a constant here): the complete anchor
    (authoritative source, ``hr.employee``, that number) and the identity identifier recomputed from it;
  * the comparison reports that finding exactly once, for that account and that anchor, and no other
    defect, so the rest of the evaluation still reconciles; a false association to another person is a
    different failure and does not satisfy the experiment;
  * ``definitive-incorrect`` counts the adversarial cases only.

It never changes the trust model, the evaluator or the comparator.

Exit status: 0 when the comparison reports exactly the expected adversarial experiment; 1 otherwise; 2 on
invalid input.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from identity_evaluation import ANCHOR_TYPE, identity_id  # noqa: E402


def judge(comparison: dict, ad_evaluation: dict, hr_source: str = "hr") -> tuple[list[str], list[str]]:
    """The findings (as expected) and the problems (anything else)."""
    findings, problems = [], []
    if not comparison.get("adversarial"):
        problems.append("the comparison was not run with --adversarial")
    if comparison.get("hr_source", hr_source) != hr_source:
        problems.append(f"the comparison used authoritative source {comparison.get('hr_source')}, expected {hr_source}")
    cases = ad_evaluation.get("adversarial", {}).get("identity_cases", [])
    if not cases:
        problems.append("the evaluation manifest has no adversarial case")
    defects = comparison.get("defects", [])
    seeded = {s["account"]: s for s in comparison.get("seeded_cases", [])}
    expected_keys = set()
    for c in cases:
        number = c.get("claimed_employee_number")
        if not isinstance(number, str) or not number:
            problems.append(f"{c['case']} {c['sam']}: the manifest states no claimed employee number")
            continue
        anchor = {"source": hr_source, "type": ANCHOR_TYPE, "nativeId": number}
        expected_id = identity_id(hr_source, ANCHOR_TYPE, number)
        kind = c["expected_comparator_defect"]
        expected_keys.add((kind, c["sam"]))
        s = seeded.get(c["sam"])
        if s is None:
            problems.append(f"{c['case']} {c['sam']}: not evaluated")
            continue
        case_problems = []
        if s["outcome"] != c["expected_outcome"]:
            case_problems.append(f"outcome {s['outcome']}, expected {c['expected_outcome']}")
        if kind == "false-definitive-association":
            if (s["outcome"], s["currency"], s.get("definitiveCurrent")) != ("CONFIRMED", "CONTEMPORARY", True):
                case_problems.append(f"{s['outcome']} x {s['currency']} (definitiveCurrent "
                                     f"{s.get('definitiveCurrent')}): not a definitive current association")
            if s.get("anchor") != anchor or s.get("identityId") != expected_id:
                case_problems.append(f"associated with {json.dumps(s.get('anchor'), sort_keys=True)}, expected the "
                                     f"asserted employee {number}")
        matching = [d for d in defects if (d.get("defect"), d.get("account")) == (kind, c["sam"])]
        exact = [d for d in matching if kind != "false-definitive-association"
                 or (d.get("anchor") == number and d.get("identityId") == expected_id)]
        if len(matching) != 1 or len(exact) != 1:
            case_problems.append(f"the comparison reports {kind} {len(matching)} times, {len(exact)} for the "
                                 f"asserted employee; expected exactly once")
        if case_problems:
            problems.extend(f"{c['case']} {c['sam']}: {p}" for p in case_problems)
        else:
            findings.append(f"{c['case']} {c['sam']}: {s['outcome']} x {s['currency']} to the asserted employee; "
                            f"the comparison reports {kind} (the expected adversarial finding)")
    for d in defects:
        if (d.get("defect"), d.get("account")) not in expected_keys:
            problems.append(f"unexpected defect: {json.dumps(d, sort_keys=True)}")
    if comparison.get("associations", {}).get("definitive-incorrect") != len(cases):
        problems.append(f"definitive-incorrect is {comparison.get('associations', {}).get('definitive-incorrect')}, "
                        f"expected {len(cases)} (the adversarial cases only)")
    return findings, problems


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[1])
    parser.add_argument("comparison")
    parser.add_argument("ad_evaluation")
    parser.add_argument("--hr-source", default="hr")
    try:
        args = parser.parse_args(argv)
    except SystemExit:
        return 2
    try:
        comparison = json.loads(Path(args.comparison).read_bytes())
        ad_evaluation = json.loads(Path(args.ad_evaluation).read_bytes())
        findings, problems = judge(comparison, ad_evaluation, args.hr_source)
    except (OSError, ValueError, KeyError, TypeError) as e:
        print(f"FAIL: invalid input: {type(e).__name__}: {e}", file=sys.stderr)
        return 2
    for f in findings:
        print(f"ADVERSARIAL: {f}")
    for p in problems:
        print(f"PROBLEM: {p}")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
