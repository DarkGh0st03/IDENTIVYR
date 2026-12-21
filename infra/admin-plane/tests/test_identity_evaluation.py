"""Tests of identity_evaluation.py and identity_adversarial.py, the M1.4c lab's comparison of an identity
evaluation with the ground truth (ADR-043 §11).

The denominators come from the evaluation manifest, never from the identity report: a principal removed
from the report, reported twice, or reported under a native id the projection does not resolve is a
reconciliation defect, and a definitive association is counted whether or not its ground truth resolves.
A confirmation of a seeded ambiguity, a false definitive association or an unexpected seeded outcome is a
correctness defect. The adversarial spoof (C-61) is judged apart: there the false definitive association is
the expected finding, for exactly the seeded account and the employee number its fixture asserts.

The final targeted review (2026-12-19) added seven mutations the comparator or the harness had accepted:
a principal's type changed with its native id kept (M1), a definitive association's anchor source changed
(M2) or its anchor removed (M3), a HISTORICAL association still flagged definitive (M4), both report
contexts emptied (M5), and the C-61 association made HISTORICAL (M6) or moved to another existing employee
(M7). Each is reproduced here and must be refused; the valid baseline, the legitimate C-18 and the correct
C-61 experiment must still be accepted.

Run: python3 -m unittest discover -s infra/admin-plane/tests -v
"""

import copy
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "infra" / "active-directory-lab"))
sys.path.insert(0, str(ROOT / "tools" / "synthetic-org"))
import ad_fixtures  # noqa: E402
import identity_adversarial as ia  # noqa: E402
import identity_evaluation as ie  # noqa: E402
import synthetic_org as so  # noqa: E402

AD = "ad-lab"
HR = "hr"
SEED = 20261207  # the laboratory's seed, used by the Technical Coordinator's mutation experiments
CONTEXT = {"evaluatorVersion": "identity-correlation/2", "projectionConfigurationDigest": "0123456789abcdef" * 2,
           "epochs": {AD: "a" * 32, HR: "b" * 32}}
NATIVE_KIND = {"ad.user": "AD_USER", "ad.computer": "AD_COMPUTER", "ad.group": "AD_GROUP"}


def identity_id(number):
    return ie.identity_id(HR, "hr.employee", number)


class IdentityEvaluationTest(unittest.TestCase):
    """A small dataset, its directory fixtures, and identity reports built to agree or disagree with them."""

    @classmethod
    def setUpClass(cls):
        cls.dir = Path(tempfile.mkdtemp(prefix="idv-identity-eval-"))
        so.write(so.Config.of("small", SEED), cls.dir / "org")
        organization = json.loads((cls.dir / "org" / "organization.json").read_bytes())
        _, cls.evaluation = ad_fixtures.active_directory_fixtures(organization)
        cls.hr_numbers = {p["employee_number"] for p in organization["hr_records"]}

    def reports(self, override=None, adversarial=False):
        """A projection report and an identity report that apply the rules to the fixtures' attributes, with
        every part of the ADR-043 contract: native kinds, candidates, and identity records that list their
        associations (direct and as a candidate)."""
        objects, principals, identities = [], [], {}
        links: dict[str, list] = {}
        everything = dict(self.evaluation["objects"])
        if adversarial:
            everything.update(self.evaluation["adversarial"]["objects"])
        claimants = {}
        for sam, o in everything.items():
            if o["type"] == "ad.user":
                for v in {o.get("employee_id"), o.get("employee_number")} - {None}:
                    claimants.setdefault(v, set()).add(sam)

        def anchor(number):
            return {"source": HR, "type": "hr.employee", "nativeId": number}

        for i, (sam, o) in enumerate(sorted(everything.items())):
            native = f"guid-{i}"
            ref = {"source": AD, "type": o["type"], "nativeId": native}
            objects.append({"type": o["type"], "nativeId": native,
                            "applicableVersion": {"facts": {"sam_account_name": sam}}})
            values = {o.get("employee_id"), o.get("employee_number")} - {None} if o["type"] == "ad.user" else set()
            number, outcome = None, "UNSUPPORTED" if o["type"] == "ad.computer" else "NOT_APPLICABLE"
            candidates = []
            if o["type"] == "ad.user":
                known = sorted(v for v in values if v in self.hr_numbers)
                if not values:
                    outcome = "UNRESOLVED"
                elif len(values) > 1 or any(len(claimants[v]) > 1 for v in known):
                    outcome = "AMBIGUOUS"
                    candidates = known
                elif not known:
                    outcome = "UNRESOLVED"
                else:
                    outcome, number = "CONFIRMED", known[0]
            if override and sam in override:
                outcome, number = override[sam]
                candidates = []
            identity = identity_id(number) if number else None
            if identity:
                identities[identity] = number
                links.setdefault(identity, []).append({"principal": dict(ref), "outcome": outcome,
                                                       "currency": "CONTEMPORARY"})
            for v in candidates:
                identities[identity_id(v)] = v
                links.setdefault(identity_id(v), []).append({"principal": dict(ref), "outcome": outcome,
                                                             "currency": "CONTEMPORARY"})
            principals.append({
                "ref": ref,
                "classification": {"nativeKind": NATIVE_KIND[o["type"]],
                                   "operator": "HUMAN_ASSOCIATED" if outcome == "CONFIRMED" else "UNDETERMINED"},
                "association": {"outcome": outcome, "currency": "CONTEMPORARY", "identityId": identity,
                                "anchor": anchor(number) if identity else None,
                                "candidates": [{"identityId": identity_id(v), "anchor": anchor(v), "value": v}
                                               for v in candidates],
                                "definitiveCurrent": outcome == "CONFIRMED", "reasons": []},
                "ownership": {"state": "UNDETERMINED"},
            })
        projection = {"context": {"configurationDigest": CONTEXT["projectionConfigurationDigest"],
                                  "epochs": dict(CONTEXT["epochs"])},
                      "sources": [{"source": {"source": AD}, "objects": objects, "truncated": False}]}
        identity = {"context": copy.deepcopy(CONTEXT), "authoritativeSource": {"source": HR},
                    "identities": [{"identityId": k, "anchor": anchor(v), "associations": links.get(k, [])}
                                   for k, v in sorted(identities.items())],
                    "principals": principals}
        return identity, projection

    def record(self, identity, identity_key):
        return next(i for i in identity["identities"] if i["identityId"] == identity_key)

    def relink(self, identity, ref, old_key, new_key, outcome, currency):
        """Moves (or rewrites) a principal's entry between identity records, keeping the records consistent."""
        old = self.record(identity, old_key)
        old["associations"] = [x for x in old["associations"] if x["principal"] != ref]
        self.record(identity, new_key)["associations"].append({"principal": dict(ref), "outcome": outcome,
                                                              "currency": currency})

    def spoof(self, identity, projection):
        names = {o["applicableVersion"]["facts"]["sam_account_name"]: o["nativeId"]
                 for o in projection["sources"][0]["objects"]}
        native = names["idv-adv-spoof"]
        return next(p for p in identity["principals"] if p["ref"]["nativeId"] == native)

    def compare(self, identity, projection, adversarial=False):
        return ie.evaluate(identity, projection, self.evaluation, self.dir / "org", AD, HR, adversarial)

    def run_evaluation(self, override=None):
        return self.compare(*self.reports(override))

    def defects(self, result):
        return {d["defect"] for d in result["defects"]}

    def ordinary_confirmed(self, identity, projection):
        """The report entry and the account name of an ordinary, correctly confirmed dataset account."""
        cases = {c["sam"] for c in self.evaluation["identity_cases"]}
        names = {o["nativeId"]: o["applicableVersion"]["facts"]["sam_account_name"]
                 for o in projection["sources"][0]["objects"]}
        for p in identity["principals"]:
            sam = names[p["ref"]["nativeId"]]
            if p["association"]["definitiveCurrent"] and sam not in cases:
                return p, sam
        self.fail("no ordinary confirmed account")

    def test_rules_applied_as_designed_give_no_defect_and_reconcile(self):
        result = self.run_evaluation()
        self.assertEqual([], result["defects"])
        self.assertEqual("pass", result["status"])
        a, d = result["associations"], result["denominators"]
        self.assertEqual(a["definitive-current"], a["definitive-correct"])
        self.assertEqual(0, a["definitive-unverifiable"])
        self.assertGreater(a["ambiguous-preserved"], 0)
        self.assertGreater(a["missing-correct"], 0, "accounts without the attribute and seeded ambiguities are missed, not hidden")
        principal_types = [o for o in self.evaluation["objects"].values() if o["type"] in ie.PRINCIPAL_TYPES]
        self.assertEqual(len(principal_types), d["expected"], "the denominator is the manifest's, not the report's")
        self.assertEqual(d["expected"], d["expected-evaluated"])
        self.assertEqual(d["expected"], d["expected-owned-by-a-person"] + d["expected-not-owned-by-a-person"])
        self.assertEqual(0, d["expected-missing"])
        self.assertEqual(1, d["intentionally-excluded"])
        self.assertEqual([{"account": "ext-auditor", "reason": "outside-the-covered-subtree"}], result["intentionally_excluded"])
        self.assertTrue(all(s["ok"] for s in result["seeded_cases"]))
        self.assertEqual({"C-04", "C-04B", "C-05", "C-08", "C-18"}, {s["case"] for s in result["seeded_cases"]})
        # The legitimate C-18 (an SPN account issued to its owner, the only claimant) stays a correct
        # definitive association: the integrity checks do not touch it.
        c18 = next(s for s in result["seeded_cases"] if s["case"] == "C-18")
        self.assertEqual(("CONFIRMED", "CONTEMPORARY", True), (c18["outcome"], c18["currency"], c18["definitiveCurrent"]))

    def test_removing_an_ordinary_principal_is_a_defect_not_a_smaller_denominator(self):
        baseline = self.run_evaluation()
        identity, projection = self.reports()
        p, sam = self.ordinary_confirmed(identity, projection)
        identity["principals"].remove(p)
        result = self.compare(identity, projection)
        self.assertEqual("defects", result["status"])
        self.assertIn({"defect": "missing-principal", "account": sam}, result["defects"])
        self.assertEqual(baseline["denominators"]["expected"], result["denominators"]["expected"])
        self.assertEqual(1, result["denominators"]["expected-missing"])

    def test_a_duplicated_principal_is_a_defect(self):
        identity, projection = self.reports()
        p, _ = self.ordinary_confirmed(identity, projection)
        identity["principals"].append(copy.deepcopy(p))
        result = self.compare(identity, projection)
        self.assertIn("principal-reported-more-than-once", self.defects(result))
        self.assertNotEqual("pass", result["status"])

    def test_an_unknown_native_id_is_counted_and_is_a_defect(self):
        baseline = self.run_evaluation()
        identity, projection = self.reports()
        p, sam = self.ordinary_confirmed(identity, projection)
        p["ref"]["nativeId"] = "guid-not-projected"
        result = self.compare(identity, projection)
        self.assertTrue({"unresolved-native-id", "definitive-association-unverifiable", "missing-principal"}
                        <= self.defects(result))
        a = result["associations"]
        self.assertEqual(baseline["associations"]["definitive-current"], a["definitive-current"],
                         "a definitive association is counted even when its ground truth cannot be resolved")
        self.assertEqual(1, a["definitive-unverifiable"])
        self.assertEqual(baseline["associations"]["definitive-correct"] - 1, a["definitive-correct"])
        self.assertIn({"defect": "missing-principal", "account": sam}, result["defects"])

    def test_projection_and_manifest_disagreements_are_defects(self):
        identity, projection = self.reports()
        projection["sources"][0]["objects"].append(
            {"type": "ad.user", "nativeId": "guid-extra", "applicableVersion": {"facts": {"sam_account_name": "not-expected"}}})
        twice = copy.deepcopy(projection["sources"][0]["objects"][0])
        twice["nativeId"] = "guid-again"
        projection["sources"][0]["objects"].append(twice)
        result = self.compare(identity, projection)
        self.assertTrue({"unexpected-projected-principal", "projected-under-several-native-ids"} <= self.defects(result))

    def test_incompatible_reports_are_a_defect(self):
        identity, projection = self.reports()
        projection["context"]["epochs"][AD] = "b" * 32
        self.assertIn({"defect": "reports-incompatible", "field": "source-epochs"}, self.compare(identity, projection)["defects"])
        identity, projection = self.reports()
        identity["context"]["projectionConfigurationDigest"] = "fedcba9876543210" * 2
        self.assertIn("reports-incompatible", self.defects(self.compare(identity, projection)))

    def test_inconsistent_anchor_references_are_defects(self):
        identity, projection = self.reports()
        identity["identities"][0]["anchor"]["nativeId"] = "E999998"
        p, _ = self.ordinary_confirmed(identity, projection)
        p["association"]["identityId"] = "idv-identity:v1:" + "a" * 32
        result = self.compare(identity, projection)
        self.assertTrue({"identity-id-not-of-its-anchor", "anchor-not-an-employee", "association-to-unknown-identity"}
                        <= self.defects(result))

    def test_the_identity_identifier_matches_the_published_test_vector(self):
        # IdentityIdTest's vector (Java): the comparison recomputes identifiers independently of the evaluator.
        self.assertEqual("idv-identity:v1:iyi6ueapfo6esucuayernhnfexcp4gic", ie.identity_id("hr", "hr.employee", "e1001"))
        self.assertEqual("idv-identity:v1:q4cjrftf3yu52r6jmy7qs44srlctqac2", ie.identity_id("hr", "hr.employee", "E1001"))
        self.assertEqual("idv-identity:v1:yyb7gjvxgoozop7upparqwusz6gfftiz", ie.identity_id("hr", "hr.employee", "00042"))

    def test_a_confirmed_seeded_ambiguity_is_a_defect(self):
        number = self.evaluation["objects"]["idv-c04b-dup"]["employee_id"]
        result = self.run_evaluation({"idv-c04b-dup": ("CONFIRMED", number)})
        kinds = self.defects(result)
        self.assertIn("seeded-ambiguity-confirmed", kinds)
        self.assertIn("false-definitive-association", kinds, "the duplicate is owned by nobody")
        self.assertIn("seeded-case-outcome", kinds)

    def test_an_association_to_the_wrong_person_is_a_defect(self):
        sam = next(s for s, o in self.evaluation["objects"].items() if o["type"] == "ad.user" and o.get("employee_id")
                   and not any(c["sam"] == s for c in self.evaluation["identity_cases"]))
        other = sorted(self.hr_numbers)[-1]
        result = self.run_evaluation({sam: ("CONFIRMED", other)})
        self.assertIn({"defect": "false-definitive-association", "account": sam, "anchor": other,
                       "identityId": identity_id(other), "case": None}, result["defects"])
        self.assertEqual(1, result["associations"]["definitive-incorrect"])

    def test_the_unique_spoof_is_a_false_definitive_association_and_judged_apart(self):
        # C-61: the evaluator confirms it under the trust model; the comparison must report it.
        identity, projection = self.reports(adversarial=True)
        self.assertIn("unexpected-projected-principal", self.defects(self.compare(identity, projection)),
                      "without --adversarial the spoof is not part of the expected population")
        result = self.compare(identity, projection, adversarial=True)
        claimed = self.evaluation["adversarial"]["identity_cases"][0]["claimed_employee_number"]
        self.assertEqual(claimed, self.evaluation["adversarial"]["objects"]["idv-adv-spoof"]["employee_id"])
        self.assertEqual([{"defect": "false-definitive-association", "account": "idv-adv-spoof", "anchor": claimed,
                           "identityId": identity_id(claimed), "case": "C-61"}], result["defects"])
        findings, problems = ia.judge(result, self.evaluation)
        self.assertEqual([], problems)
        self.assertEqual(1, len(findings))
        # The harness refuses a comparison that missed the spoof, or that reports anything else as well.
        missed = copy.deepcopy(result)
        missed["defects"] = []
        missed["associations"]["definitive-incorrect"] = 0
        self.assertTrue(ia.judge(missed, self.evaluation)[1])
        extra = copy.deepcopy(result)
        extra["defects"].append({"defect": "missing-principal", "account": "x"})
        self.assertTrue(ia.judge(extra, self.evaluation)[1])

    # --- The final targeted review's mutations (M1 to M7) -------------------------------------------------

    def test_m1_a_principal_type_changed_with_its_native_id_kept_is_a_defect(self):
        identity, projection = self.reports()
        p, sam = self.ordinary_confirmed(identity, projection)
        p["ref"]["type"] = "ad.group"
        result = self.compare(identity, projection)
        self.assertEqual("defects", result["status"])
        self.assertIn({"defect": "principal-type-inconsistent", "nativeId": p["ref"]["nativeId"], "reported": "ad.group",
                       "projected": "ad.user"}, result["defects"])
        self.assertIn({"defect": "missing-principal", "account": sam}, result["defects"])
        # The same with the native kind changed as well: the reference itself still does not resolve.
        p["classification"]["nativeKind"] = "AD_GROUP"
        self.assertIn("principal-type-inconsistent", self.defects(self.compare(identity, projection)))
        # A projected type that differs from the manifest's is a defect of its own.
        identity, projection = self.reports()
        o = next(o for o in projection["sources"][0]["objects"] if o["type"] == "ad.user")
        o["type"] = "ad.group"
        self.assertIn("projected-type-not-expected", self.defects(self.compare(identity, projection)))

    def test_m2_a_definitive_anchor_of_another_source_is_a_defect(self):
        identity, projection = self.reports()
        p, _ = self.ordinary_confirmed(identity, projection)
        p["association"]["anchor"]["source"] = AD
        result = self.compare(identity, projection)
        self.assertEqual("defects", result["status"])
        self.assertTrue({"association-anchor-invalid", "definitive-without-identity"} <= self.defects(result))
        self.assertEqual(1, result["associations"]["definitive-unverifiable"],
                         "an association whose anchor is invalid cannot be verified; it is not counted correct")

    def test_m3_a_definitive_association_without_its_anchor_is_a_defect(self):
        identity, projection = self.reports()
        p, _ = self.ordinary_confirmed(identity, projection)
        p["association"]["anchor"] = None
        result = self.compare(identity, projection)
        self.assertIn({"defect": "association-anchor-invalid", "nativeId": p["ref"]["nativeId"], "problem": "missing"},
                      result["defects"])
        p["association"]["anchor"] = {"source": HR, "type": "hr.employee"}
        self.assertIn("association-anchor-invalid", self.defects(self.compare(identity, projection)))
        p["association"]["anchor"] = {"source": HR, "type": "hr.employee", "nativeId": sorted(self.hr_numbers)[0]}
        self.assertTrue({"association-id-not-of-its-anchor", "association-anchor-inconsistent"}
                        <= self.defects(self.compare(identity, projection)))

    def test_m4_a_historical_association_flagged_definitive_is_a_defect(self):
        identity, projection = self.reports()
        p, _ = self.ordinary_confirmed(identity, projection)
        p["association"]["currency"] = "HISTORICAL"
        self.relink(identity, p["ref"], p["association"]["identityId"], p["association"]["identityId"],
                    "CONFIRMED", "HISTORICAL")
        result = self.compare(identity, projection)
        self.assertEqual(["definitive-flag-inconsistent"], sorted(self.defects(result)))
        # Unrecognized values and a non-boolean flag are defects too; so is a definitive flag missing.
        p["association"]["currency"] = "RECENT"
        self.assertIn("association-value-unrecognized", self.defects(self.compare(identity, projection)))
        p["association"]["currency"] = "CONTEMPORARY"
        p["association"]["definitiveCurrent"] = "true"
        self.assertIn("definitive-flag-inconsistent", self.defects(self.compare(identity, projection)))
        identity, projection = self.reports()
        p, _ = self.ordinary_confirmed(identity, projection)
        p["association"]["definitiveCurrent"] = False
        self.assertIn("definitive-flag-inconsistent", self.defects(self.compare(identity, projection)))

    def test_m5_missing_contexts_never_establish_compatibility(self):
        identity, projection = self.reports()
        identity["context"], projection["context"] = {}, {}
        result = self.compare(identity, projection)
        self.assertEqual("defects", result["status"])
        self.assertEqual({"report-context-invalid"}, self.defects(result))
        fields = {(d["report"], d["field"]) for d in result["defects"]}
        self.assertTrue({("identity", "projectionConfigurationDigest"), ("identity", "epochs"),
                         ("projection", "configurationDigest"), ("projection", "epochs")} <= fields)
        # One side missing, or a required source missing from both epoch maps, is not compatible either.
        identity, projection = self.reports()
        del projection["context"]["configurationDigest"]
        self.assertIn("report-context-invalid", self.defects(self.compare(identity, projection)))
        identity, projection = self.reports()
        del identity["context"]["epochs"][HR]
        del projection["context"]["epochs"][HR]
        self.assertIn({"defect": "report-context-invalid", "report": "identity", "field": "epochs.hr"},
                      self.compare(identity, projection)["defects"])

    def test_m6_a_non_current_spoof_does_not_satisfy_the_adversarial_experiment(self):
        identity, projection = self.reports(adversarial=True)
        a = self.spoof(identity, projection)["association"]
        a["currency"] = "HISTORICAL"
        result = self.compare(identity, projection, adversarial=True)
        self.assertIn("definitive-flag-inconsistent", self.defects(result))
        self.assertTrue(ia.judge(result, self.evaluation)[1])
        # Consistent everywhere (identity record updated, flag true): the harness itself refuses it.
        identity, projection = self.reports(adversarial=True)
        p = self.spoof(identity, projection)
        p["association"]["currency"] = "HISTORICAL"
        self.relink(identity, p["ref"], p["association"]["identityId"], p["association"]["identityId"],
                    "CONFIRMED", "HISTORICAL")
        result = self.compare(identity, projection, adversarial=True)
        problems = ia.judge(result, self.evaluation)[1]
        self.assertTrue(any("not a definitive current association" in x for x in problems), problems)
        # And the comparison's own record of the case, edited to look current, is refused by its defects.
        p["association"]["definitiveCurrent"] = False
        result = self.compare(identity, projection, adversarial=True)
        self.assertTrue(ia.judge(result, self.evaluation)[1])

    def test_m7_a_spoof_associated_with_another_person_does_not_satisfy_the_experiment(self):
        claimed = self.evaluation["adversarial"]["identity_cases"][0]["claimed_employee_number"]
        other = next(n for n in sorted(self.hr_numbers) if n != claimed)
        identity, projection = self.reports(adversarial=True, override={"idv-adv-spoof": ("CONFIRMED", other)})
        result = self.compare(identity, projection, adversarial=True)
        # The comparator's ordinary failure is unchanged: a false definitive association, now to another anchor.
        self.assertEqual([{"defect": "false-definitive-association", "account": "idv-adv-spoof", "anchor": other,
                           "identityId": identity_id(other), "case": "C-61"}], result["defects"])
        problems = ia.judge(result, self.evaluation)[1]
        self.assertTrue(any("expected the asserted employee" in x for x in problems), problems)
        self.assertTrue(any("for the asserted employee" in x for x in problems), problems)

    def test_the_correct_adversarial_experiment_still_passes_its_separate_judgement(self):
        identity, projection = self.reports(adversarial=True)
        result = self.compare(identity, projection, adversarial=True)
        findings, problems = ia.judge(result, self.evaluation)
        self.assertEqual([], problems)
        self.assertEqual(1, len(findings))
        self.assertEqual(1, result["associations"]["definitive-incorrect"])
        # The harness reads the asserted number from the manifest: another manifest, another expectation.
        manifest = copy.deepcopy(self.evaluation)
        manifest["adversarial"]["identity_cases"][0]["claimed_employee_number"] = sorted(self.hr_numbers)[0]
        self.assertTrue(ia.judge(result, manifest)[1])

    def test_candidate_and_identity_record_integrity(self):
        identity, projection = self.reports()
        ambiguous = next(p for p in identity["principals"] if p["association"]["candidates"])
        ambiguous["association"]["candidates"][0]["value"] = "E999999"
        self.assertIn("candidate-reference-invalid", self.defects(self.compare(identity, projection)))
        identity, projection = self.reports()
        p, _ = self.ordinary_confirmed(identity, projection)
        self.record(identity, p["association"]["identityId"])["associations"] = []
        self.assertIn("identity-record-inconsistent", self.defects(self.compare(identity, projection)))
        identity, projection = self.reports()
        unresolved = next(p for p in identity["principals"] if p["association"]["outcome"] == "UNRESOLVED")
        unresolved["association"]["identityId"] = identity_id(sorted(self.hr_numbers)[0])
        self.assertIn("identity-on-an-unassociated-outcome", self.defects(self.compare(identity, projection)))
        identity, projection = self.reports()
        p, _ = self.ordinary_confirmed(identity, projection)
        p["classification"]["nativeKind"] = "AD_GROUP"
        self.assertIn("native-kind-inconsistent", self.defects(self.compare(identity, projection)))

    def test_cli_exit_codes(self):
        identity, projection = self.reports()
        files = {}
        for name, data in (("identity", identity), ("projection", projection), ("evaluation", self.evaluation)):
            files[name] = self.dir / f"{name}.json"
            files[name].write_text(json.dumps(data), encoding="utf-8")
        args = [str(files["identity"]), str(files["projection"]), str(files["evaluation"]), str(self.dir / "org"),
                "--ad-source", AD, "--output", str(self.dir / "out.json")]
        self.assertEqual(0, ie.main(args))
        self.assertTrue((self.dir / "out.json").is_file())
        p, _ = self.ordinary_confirmed(identity, projection)
        identity["principals"].remove(p)
        files["identity"].write_text(json.dumps(identity), encoding="utf-8")
        self.assertEqual(1, ie.main(args), "a reconciliation defect fails the comparison")
        truncated = copy.deepcopy(projection)
        truncated["sources"][0]["truncated"] = True
        files["projection"].write_text(json.dumps(truncated), encoding="utf-8")
        self.assertEqual(2, ie.main(args))
        self.assertEqual(2, ia.main([str(self.dir / "missing.json"), str(files["evaluation"])]))
        self.assertEqual(2, ia.main([]))


if __name__ == "__main__":
    unittest.main()
