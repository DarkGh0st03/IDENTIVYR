"""Tests of projection_check.py, the lab's check of the core's projection report (M1.4b): its checks and,
above all, its invariants (no claim beyond the evidence), so that a lab cannot pass on a report that
overstates what was observed.

Run: python3 -m unittest discover -s infra/admin-plane/tests -v
"""

import copy
import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import projection_check  # noqa: E402

RECEIVED = "2026-11-02T08:00:00Z"
EVIDENCE = {"positiveFreshness": {"state": "FRESH", "anchor": RECEIVED}, "positiveEntryStatus": "COMPLETE",
            "positiveConsistency": "POINT_IN_TIME", "negativeObservationRun": None, "negativeFreshness": None}
COVERING = {"latestResult": "COMPLETE_ELIGIBLE", "latestPositiveRun": "r1", "freshness": {"state": "FRESH"},
            "consistency": "POINT_IN_TIME", "laterThanItemEvidence": False}
OBJECT = {
    "source": "k8s", "type": "k8s.role", "nativeId": "u1", "partition": "namespace:a", "applicability": "CONTEMPORARY",
    "findings": [], "presence": "OBSERVED", "latestObservation": {"runId": "r1", "runReceivedAt": RECEIVED},
    "evidence": copy.deepcopy(EVIDENCE), "coverage": copy.deepcopy(COVERING), "identityConfidence": "CONFIRMED",
    "claims": {"firstObservedAt": "2026-11-02T08:00:00Z"},
}
RELATIONSHIP = {
    "source": "k8s", "type": "k8s.binds-role", "partition": "namespace:a", "applicability": "CONTEMPORARY",
    "from": {"type": "k8s.role-binding", "nativeId": "b1", "resolved": True, "applicability": "CONTEMPORARY"},
    "to": {"type": "k8s.role", "nativeId": "u1", "resolved": True, "applicability": "CONTEMPORARY"},
    "findings": [], "presence": "OBSERVED", "latestObservation": {"runId": "r1", "runReceivedAt": RECEIVED},
    "snapshot": "SAME_SCOPE", "evidence": copy.deepcopy(EVIDENCE), "coverage": copy.deepcopy(COVERING),
    "identityConfidence": "CONFIRMED",
}
REPORT = {
    "context": {"evaluatedAt": "2026-11-02T09:00:00Z"},
    "sources": [{
        "source": {"source": "k8s", "health": "SUCCEEDING", "identityConfidence": "CONFIRMED",
                   "identityFindings": [{"code": "configured-identity-differs-from-binding"}],
                   "freshness": {"state": "FRESH"}, "unsuccessfulSinceLatestPublished": [],
                   "limitations": ["joins-across-lists-are-fuzzy"], "latestPublished": {"runId": "r1"}},
        "coverage": [{"partition": "namespace:a", "latestResult": "COMPLETE_ELIGIBLE"}],
        "objects": [OBJECT],
        "relationships": [RELATIONSHIP],
    }],
}


def check(report, *checks):
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as f:
        json.dump(report, f)
    out = io.StringIO()
    try:
        with redirect_stdout(out):
            status = projection_check.main(["projection_check.py", f.name, "k8s", *checks])
    finally:
        Path(f.name).unlink()
    return status, out.getvalue()


class ChecksTest(unittest.TestCase):

    def test_matching_checks_pass(self):
        status, out = check(REPORT, "source health == SUCCEEDING", "source latestPublished.runId == r1",
                            "source identityFindings has configured-identity-differs-from-binding",
                            "limitation joins-across-lists-are-fuzzy",
                            "objects nativeId=u1 applicability=CONTEMPORARY count == 1",
                            "objects applicability!=CONTEMPORARY count == 0",
                            "relationships from.nativeId=b1 count >= 1", "coverage latestResult=FAILED count == 0")
        self.assertEqual((status, out), (0, ""))

    def test_failing_checks_are_reported(self):
        status, out = check(REPORT, "source health == FAILING", "limitation incremental-deletions-invisible",
                            "objects applicability=UNKNOWN count >= 1", "source identityFindings has never-identified")
        self.assertEqual(status, 1)
        self.assertEqual(len(out.splitlines()), 4)

    def test_unknown_source(self):
        status, out = check({**REPORT, "sources": []})
        self.assertEqual(status, 1)
        self.assertIn("not in the report", out)


class InvariantsTest(unittest.TestCase):

    def overstated(self, mutate):
        report = copy.deepcopy(REPORT)
        mutate(report["sources"][0])
        status, out = check(report)
        self.assertEqual(status, 1, "an overstated report passed")
        return out

    def test_consistent_report_passes(self):
        self.assertEqual(check(REPORT), (0, ""))

    def test_contemporary_requires_fresh_observed_non_fuzzy_identified(self):
        self.assertIn("freshness STALE", self.overstated(
            lambda s: s["objects"][0]["evidence"]["positiveFreshness"].update(state="STALE")))
        self.assertIn("FUZZY", self.overstated(lambda s: s["objects"][0]["evidence"].update(positiveConsistency="FUZZY")))
        self.assertIn("PARTIAL entry", self.overstated(
            lambda s: s["objects"][0]["evidence"].update(positiveEntryStatus="PARTIAL")))
        self.assertIn("unsuccessful", self.overstated(
            lambda s: s["source"].update(unsuccessfulSinceLatestPublishedCount=3)))
        self.assertIn("NOT_OBSERVED", self.overstated(lambda s: s["objects"][0].update(presence="NOT_OBSERVED_IN_COMPLETE_RUN")))
        self.assertIn("identity", self.overstated(
            lambda s: s["objects"][0].update(identityConfidence="CONFLICTS_WITH_CONFIGURATION")))
        self.assertIn("unsuccessful", self.overstated(
            lambda s: s["source"].update(unsuccessfulSinceLatestPublished=[{"runId": "r2"}])))

    def test_contemporary_relationship_requires_contemporary_endpoints_in_one_scope(self):
        self.assertIn("endpoint to", self.overstated(lambda s: s["relationships"][0]["to"].update(resolved=False)))
        self.assertIn("endpoint from", self.overstated(
            lambda s: s["relationships"][0]["from"].update(applicability="HISTORICAL_ONLY")))
        self.assertIn("across snapshots", self.overstated(
            lambda s: s["relationships"][0].update(snapshot="DIFFERENT_SCOPES_SAME_RUN")))

    def test_item_age_and_consistency_are_its_own_not_later_coverage(self):
        # R01: an old observation must not take the date of a later run that covered its entry.
        self.assertIn("not at its own observation's run", self.overstated(
            lambda s: s["objects"][0]["evidence"]["positiveFreshness"].update(anchor="2026-11-02T08:55:00Z")))
        self.assertIn("later coverage did not re-observe it", self.overstated(
            lambda s: s["relationships"][0]["coverage"].update(laterThanItemEvidence=True)))
        report = copy.deepcopy(REPORT)
        item = report["sources"][0]["objects"][0]
        item.update(applicability="UNKNOWN")
        item["coverage"].update(laterThanItemEvidence=True, consistency="FUZZY")
        self.assertEqual(check(report), (0, ""))

    def test_absence_names_its_run_and_is_not_proof_of_deletion(self):
        def absent(s, run, findings):
            s["objects"][0].update(applicability="NOT_OBSERVED_IN_COMPLETE_RUN", presence="NOT_OBSERVED_IN_COMPLETE_RUN",
                                   findings=findings)
            s["objects"][0]["evidence"].update(negativeObservationRun=run,
                                               negativeFreshness={"state": "STALE", "anchor": RECEIVED})
        self.assertIn("without the run", self.overstated(
            lambda s: absent(s, None, [{"code": "negative-observation-not-proof-of-deletion"}])))
        self.assertIn("not-proof-of-deletion", self.overstated(lambda s: absent(s, "r2", [])))
        report = copy.deepcopy(REPORT)
        absent(report["sources"][0], "r2", [{"code": "negative-observation-not-proof-of-deletion"}])
        self.assertEqual(check(report), (0, ""))

    def test_no_credential_keys_and_source_times_only_as_claims(self):
        self.assertIn("sensitive key", self.overstated(lambda s: s["source"].update(keystorePassword="x")))
        self.assertIn("outside claims", self.overstated(lambda s: s["objects"][0].update(firstObservedAt="2026-11-02")))


if __name__ == "__main__":
    unittest.main()
