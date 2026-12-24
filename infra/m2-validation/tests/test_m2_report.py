"""Tests of m2_report.py: nothing gets lost between a comparison and the report, and a gate without evidence is not met."""
import copy
import importlib.util
import json
import pathlib
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("m2_report", HERE / "m2_report.py")
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

HEX = {"questions": "a" * 64, "answers": "b" * 64}
KUBERNETES = {"server": "v1.37.0", "asked": 100, "disturbances_not_noticed": 0, "digests": HEX, "unknown_by_reason": {"out-of-domain": {"cluster": 4}, "x": {"namespace:a": 6}},
              "by_class": {"decided": {"agreement:confirmed": 20, "agreement:denied": 50}, "uncovered": {"agreement:confirmed": 5, "unknown": 6},
                           "out-of-domain": {"out-of-domain-unknown": 4}, "no-request": {"not-compared:refused": 10}, "oracle-artefact": {"not-compared": 5}},
              "end_to_end": {"samples": 1, "decided agreement:confirmed": 7, "runs": 3}, "real_requests": {"allowed": 3, "refused": 4, "contradictions": 0, "examples": []}}
POTENTIAL = {"server": "v1.37.0", "answers": {"CONFIRMED": 5, "DENIED": 20, "POTENTIAL by create-pod-as": 3, "POTENTIAL by impersonate-service-account": 2}, "wrong": [],
             "as an account that does not exist": {"create-pod-as": 1}, "real requests": 99, "digests": HEX}
POSTGRESQL = ["seed\t1", "servers\t[16, 18]", "questions\t60", "not a request\t10", "decided about a column that does not exist\t5", "decided\t30", "decided: CONFIRMED\t10",
              "decided: DENIED\t20", "UNKNOWN: not covered by the discovery\t15", "reason: object-not-observed in schema:a.b\t15", "attempts: CONFIRMED, and the statement worked\t2",
              "digest of the questions\t" + "a" * 64, "digest of the answers\t" + "b" * 64]
ROWS = ["seed\t1", "servers\t[16, 18]", "questions\t60", "not compared: sequence INSERT_ROWS, other 42809\t10", "decided: CONFIRMED\t10", "decided: DENIED\t25",
        "decided: READ_ROWS DENIED\t25", "decided: UNKNOWN\t15", "degraded: DENIED\t60", "UNKNOWN: a view\t15", "reason: view-definition-not-observed in view\t15",
        "digest of the questions\t" + "a" * 64, "digest of the answers\t" + "b" * 64]
STEPS = ["seed\t1", "servers\t[16, 18]", "questions\t40", "questions: CONFIRMED\t5", "questions: DENIED\t20", "questions: POTENTIAL\t5", "questions: UNKNOWN\t10", "decided\t30",
         "reason: object-not-observed in schema:a.b\t10", "steps tried\t9", "steps made: SET_ROLE\t4", "steps made: ADMIN_SELF_GRANT\t1",
         "digest of the questions\t" + "a" * 64, "digest of the answers\t" + "b" * 64]
DIRECTORY = {"server": "Samba", "state": "complete", "answers": {"CONFIRMED": 4, "DENIED": 6, "POTENTIAL": 0, "UNKNOWN": 2}, "unknown": {"premise-unknown": {"directory": 2}},
             "compared": {"agree": 10, "false_confirmed": 0, "false_denied": 0, "other": 0}, "digests": HEX, "also": {}}


def made(domain, raw):
    return m.convert(domain, "\n".join(raw) if isinstance(raw, list) else json.dumps(raw), "c1", 1)


def changed(raw, **new):
    return {**copy.deepcopy(raw), **new}


class Conversion(unittest.TestCase):

    def test_kubernetes(self):
        r = made("kubernetes", KUBERNETES)
        self.assertEqual(r["answers"], {"CONFIRMED": 25, "DENIED": 50, "POTENTIAL": 0, "UNKNOWN": 10})
        self.assertEqual((r["not_requests"], r["counted_for_the_threshold"], r["way"]["questions"], r["also"]["real requests"], m.wrong(r)), (15, 70, 7, 7, 0))

    def test_wrong_answers_of_kubernetes(self):
        for verdict, field in (("FALSE-CONFIRMATION", "false_confirmed"), ("FALSE-DENIAL", "false_denied"), ("UNEXPLAINED-UNKNOWN", "other")):
            raw = copy.deepcopy(KUBERNETES)
            raw["by_class"]["decided"][verdict] = 1
            raw["asked"] += 1
            raw["unknown_by_reason"]["x"]["namespace:a"] += verdict == "UNEXPLAINED-UNKNOWN"
            r = made("kubernetes", raw)
            self.assertEqual((r["compared"][field], m.wrong(r)), (1, 1), verdict)
        self.assertEqual(m.wrong(made("kubernetes", changed(KUBERNETES, disturbances_not_noticed=1))), 1)
        self.assertEqual(m.wrong(made("kubernetes", changed(KUBERNETES, real_requests={"allowed": 1, "contradictions": 2}))), 2)

    def test_potential_access_of_kubernetes(self):
        r = made("kubernetes-potential", POTENTIAL)
        self.assertEqual((r["answers"], r["asked"], m.wrong(r)), ({"CONFIRMED": 5, "DENIED": 20, "POTENTIAL": 5, "UNKNOWN": 0}, 30, 0))
        r = made("kubernetes-potential", changed(POTENTIAL, wrong=[{"evaluator": ["POTENTIAL", "s", "a"]}, {"evaluator": ["DENIED", "-", "-"]}]))
        self.assertEqual(r["compared"], {"agree": 28, "false_confirmed": 0, "false_denied": 1, "other": 1})

    def test_postgresql(self):
        r = made("postgresql", POSTGRESQL)
        self.assertEqual((r["answers"]["UNKNOWN"], r["not_requests"], r["unknown"], m.wrong(r)), (15, 15, {"object-not-observed": {"schema:a.b": 15}}, 0))
        r = made("postgresql", [*POSTGRESQL, "false: DENIED\t2", "WRONG\t3", "WRONG\tsample 1 DISAGREEMENT"])
        self.assertEqual((r["compared"], m.wrong(r)), ({"agree": 28, "false_confirmed": 0, "false_denied": 2, "other": 1}, 3))

    def test_potential_access_of_postgresql(self):
        r = made("postgresql-potential", STEPS)
        self.assertEqual((r["answers"], r["also"]["steps made"], m.wrong(r)), ({"CONFIRMED": 5, "DENIED": 20, "POTENTIAL": 5, "UNKNOWN": 10}, 5, 0))
        r = made("postgresql-potential", [*STEPS, "false: DENIED\t1", "false: POTENTIAL\t2", "WRONG\t4"])
        self.assertEqual((r["compared"], m.wrong(r)), ({"agree": 27, "false_confirmed": 0, "false_denied": 1, "other": 3}, 4))

    def test_the_rows_of_postgresql(self):
        r = made("postgresql-rows", ROWS)
        self.assertEqual((r["answers"], r["not_requests"], r["counted_for_the_threshold"], m.wrong(r)), ({"CONFIRMED": 10, "DENIED": 25, "POTENTIAL": 0, "UNKNOWN": 15}, 10, 35, 0))
        # One whole answer is wrong, and in another question only a layer is.
        r = made("postgresql-rows", [*ROWS, "false: CONFIRMED\t1", "WRONG\t2", "WRONG\tone", "WRONG\ttwo"])
        self.assertEqual((r["compared"], m.wrong(r)), ({"agree": 34, "false_confirmed": 1, "false_denied": 0, "other": 1}, 2))

    def test_active_directory(self):
        self.assertEqual(made("active-directory", DIRECTORY)["counted_for_the_threshold"], 10)

    def test_numbers_that_do_not_add_up_are_refused(self):
        for domain, raw in (("kubernetes", changed(KUBERNETES, asked=101)), ("kubernetes", changed(KUBERNETES, unknown_by_reason={"x": {"cluster": 9}})),
                            ("kubernetes", changed(KUBERNETES, unknown_by_reason={"x": {"cluster": 11}})), ("kubernetes", changed(KUBERNETES, digests={"questions": "a" * 64})),
                            ("postgresql", ["questions\t61" if x.startswith("questions") else x for x in POSTGRESQL]),
                            ("active-directory", changed(DIRECTORY, compared=dict(DIRECTORY["compared"], agree=9)))):
            with self.assertRaises(m.Refused):
                made(domain, raw)


class Gates(unittest.TestCase):

    def setUp(self):
        self.results = [made("kubernetes", KUBERNETES), made("postgresql", POSTGRESQL), made("active-directory", DIRECTORY), made("postgresql-rows", ROWS), made("kubernetes-potential", POTENTIAL),
                        made("postgresql-potential", STEPS)]
        for r in self.results[:2]:
            r["counted_for_the_threshold"] = 50_000
        self.controls = [dict(domain=d, part=p, fault=f, wrong=int(e), detected=e, expected=e) for d in m.NAMES for p in ("evaluator", "connector") for f, e in (("nothing", False), ("one", True))]
        self.repeats = copy.deepcopy(self.results)

    def failed(self):
        return [g for g, ok, _ in m.gates(self.results, self.controls, self.repeats) if not ok]

    def test_all_met(self):
        self.assertEqual(self.failed(), [])

    def test_nothing_is_not_met(self):
        self.assertTrue(all(not ok for _, ok, _ in m.gates([], [], [])))

    def test_each_campaign_reaches_the_threshold_by_itself(self):
        self.results.append(copy.deepcopy(self.results[0]))
        for r in (self.results[0], self.results[-1]):
            r["counted_for_the_threshold"] = 49_999
        self.assertEqual(self.failed(), ["1. Kubernetes: no wrong answer, 50,000 decided"])

    def test_one_wrong_answer(self):
        self.results[2]["compared"].update(agree=9, false_denied=1)
        self.assertEqual(self.failed(), ["1. Active Directory: no wrong answer"])

    def test_faults(self):
        for what in ("not noticed", "no control", "control finds something"):
            self.setUp()
            mine = [c for c in self.controls if c["domain"] == "postgresql" and c["part"] == "connector"]
            if what == "not noticed":
                mine[1]["detected"] = False
            elif what == "no control":
                self.controls.remove(mine[0])
            else:
                mine[0]["detected"] = True
            self.assertEqual(self.failed(), ["2. PostgreSQL: a fault in the connector is noticed"], what)

    def test_repetition(self):
        self.repeats[1]["digests"] = {**HEX, "answers": "c" * 64}
        self.assertEqual(self.failed(), ["5. PostgreSQL: the same seed gives the same questions and answers"])
        self.repeats[1] = dict(self.repeats[1], digests=HEX, seed=2)
        self.assertEqual(self.failed(), ["5. PostgreSQL: the same seed gives the same questions and answers"])

    def test_two_commits_or_a_changed_tree(self):
        self.results[0]["commit"] = "c2"
        self.assertEqual(self.failed(), ["One commit"])
        for r in self.results:
            r["commit"] = "c1-modified"
        self.assertEqual(self.failed(), ["One commit"])


class Report(unittest.TestCase):

    def test_written_and_unknown_is_in_every_share(self):
        with tempfile.TemporaryDirectory() as d:
            d = pathlib.Path(d)
            (d / "active-directory-complete.json").write_text(json.dumps(made("active-directory", DIRECTORY)))
            self.assertEqual(m.report(d), 1)
            text = (d / "report.md").read_text()
            self.assertIn("| 4 (33.3 %) | 6 (50.0 %) | 0 (0.0 %) | 2 (16.7 %) |", text)
            self.assertIn("**not met** | no campaign", text)
            self.assertEqual(len(json.loads((d / "report.json").read_text())["results"]), 1)

    def test_a_campaign_counts_once_also_if_its_name_starts_as_another(self):
        with tempfile.TemporaryDirectory() as d:
            d = pathlib.Path(d)
            for domain, raw in (("postgresql-rows", ROWS), ("postgresql", POSTGRESQL), ("kubernetes-potential", POTENTIAL)):
                (d / f"{domain}.json").write_text(json.dumps(made(domain, raw)))
            m.report(d)
            self.assertEqual([r["domain"] for r in json.loads((d / "report.json").read_text())["results"]], ["kubernetes-potential", "postgresql", "postgresql-rows"])


if __name__ == "__main__":
    unittest.main()
