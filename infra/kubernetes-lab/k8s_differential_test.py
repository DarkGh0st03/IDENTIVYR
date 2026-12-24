"""Tests of k8s_differential.py that need no cluster: the class of a question depends on the question alone, and a wrong answer is an error.

  python -I k8s_differential_test.py
"""
import importlib.util
import inspect
import pathlib
import random
import unittest

spec = importlib.util.spec_from_file_location("k8s_differential", pathlib.Path(__file__).with_name("k8s_differential.py"))
h = importlib.util.module_from_spec(spec)
spec.loader.exec_module(h)

ALL = {"get", "list", "watch", "create", "update", "patch", "delete", "deletecollection"}
ENDPOINTS = {("", "pods"): (True, ALL), ("", "pods/log"): (True, {"get"}), ("", "pods/exec"): (True, {"get", "create"}), ("", "nodes"): (False, ALL),
             ("", "namespaces"): (False, ALL - {"deletecollection"}), ("", "secrets"): (True, ALL), ("", "serviceaccounts"): (True, ALL),
             ("apps", "deployments"): (True, ALL), ("batch", "jobs"): (True, ALL)}
ACCOUNTS = {f"{h.SA}:{h.A}:sa1"}
pods = lambda verb="get", sub=None, ns=h.A, name="x", group="", resource="pods": h.request(verb, group, resource, sub, ns, name)


def classed(q, user="ann", groups=(), told=True, withheld=False):
    return h.classify(user, list(groups), q, told, withheld, ACCOUNTS, ENDPOINTS)


class Classes(unittest.TestCase):

    def test_requests_that_do_not_exist(self):
        for q in (pods(name=None), pods(ns=None), pods("post"), pods("list", "log"), pods(group="apps"), pods("get", "nothing"),
                  pods(resource="nodes"), pods("update", "log"), pods("list", resource="namespaces", name=None), pods(resource="namespaces", ns=h.B, name=h.A),
                  pods("impersonate"), pods("exec", "exec")):
            self.assertEqual(classed(q), "no-request", q)

    def test_requests_that_exist(self):
        for q in (pods(), pods("list", name=None), pods("list", ns=None, name=None), pods("watch", name="x"), pods("get", "log"), pods("create", "exec"),
                  pods("deletecollection", name=None), pods(resource="nodes", ns=None), pods(resource="namespaces", ns=h.A, name=h.A),
                  pods("watch", resource="namespaces", ns=h.A, name=h.A), h.request("get", url="/healthz"), h.request("list", url="/idv")):
            self.assertEqual(classed(q), "decided", q)

    def test_the_other_classes(self):
        self.assertEqual(classed(pods("create", name=None)), "name-open")
        for verb in ("create", "deletecollection"):
            self.assertEqual(classed(pods(verb)), "name-unseen")
            self.assertEqual(classed(pods(verb), told=False), "oracle-artefact")
            self.assertEqual(classed(pods(verb), withheld=True), "oracle-artefact")
        self.assertEqual(classed(pods(), user=f"{h.SA}:{h.A}:ghost"), "oracle-artefact")
        self.assertEqual(classed(pods(), told=False), "groups-unknown")
        self.assertEqual(classed(pods(), user=f"{h.SA}:{h.A}:sa1", told=False), "decided")
        self.assertEqual(classed(pods(), withheld=True), "uncovered")
        self.assertEqual(classed(pods(), groups=[h.MASTERS]), "out-of-domain")
        self.assertEqual(classed(pods(), user="system:node:n1"), "out-of-domain")

    def test_an_answer_cannot_change_the_class(self):
        self.assertEqual(list(inspect.signature(h.classify).parameters), ["user", "groups", "q", "told", "withheld", "accounts", "endpoints"])
        source = inspect.getsource(h.compare)
        self.assertLess(source.index("classify("), min(source.index(".ask("), source.index(".review(")))


class Verdicts(unittest.TestCase):

    def test_every_wrong_answer_is_an_error(self):
        for cls, outcome, allowed, reasons, expected in (
                ("decided", "CONFIRMED", False, "", "FALSE-CONFIRMATION"), ("decided", "DENIED", True, "", "FALSE-DENIAL"),
                ("decided", "UNKNOWN", False, "x", "UNEXPLAINED-UNKNOWN"), ("decided", "REFUSED", False, "", "REFUSED-REQUEST"),
                ("groups-unknown", "DENIED", False, "", "DENIED-WITHOUT-KNOWLEDGE"), ("uncovered", "DENIED", True, "", "DENIED-WITHOUT-KNOWLEDGE"), ("uncovered", "CONFIRMED", False, "", "FALSE-CONFIRMATION"),
                ("out-of-domain", "DENIED", False, "", "OUT-OF-DOMAIN-DECIDED"), ("name-open", "UNKNOWN", True, "request-name-not-given", "UNEXPLAINED-UNKNOWN"),
                ("name-open", "UNKNOWN", False, "other", "UNEXPLAINED-UNKNOWN")):
            self.assertEqual(h.verdict(cls, outcome, allowed, reasons), expected)

    def test_unknown_groups_do_not_hide_what_the_name_is_granted(self):
        self.assertEqual(h.verdict("groups-unknown", "UNKNOWN", True, "", True), "MISSED-CONFIRMATION")
        self.assertEqual(h.verdict("groups-unknown", "UNKNOWN", True, "", False), "unknown")
        self.assertEqual(h.verdict("groups-unknown", "CONFIRMED", True, "", True), "agreement")

    def test_a_name_that_the_server_may_not_see(self):
        why = "name-not-known-when-authorized"
        for outcome, named, unnamed, reasons, expected in (
                ("DENIED", False, True, "", "FALSE-DENIAL"), ("DENIED", True, False, "", "FALSE-DENIAL"), ("DENIED", False, False, "", "agreement"),
                ("CONFIRMED", True, False, "", "FALSE-CONFIRMATION"), ("CONFIRMED", False, True, "", "FALSE-CONFIRMATION"),
                ("CONFIRMED", True, True, "", "agreement"), ("UNKNOWN", True, False, why, "unknown"), ("UNKNOWN", False, True, why, "unknown"),
                ("UNKNOWN", False, False, why, "UNEXPLAINED-UNKNOWN"), ("UNKNOWN", True, False, "other", "UNEXPLAINED-UNKNOWN")):
            self.assertEqual(h.verdict("name-unseen", outcome, named, reasons, False, unnamed), expected)

    def test_agreements(self):
        self.assertEqual(h.verdict("decided", "CONFIRMED", True, ""), "agreement")
        self.assertEqual(h.verdict("decided", "DENIED", False, ""), "agreement")
        self.assertEqual(h.verdict("name-open", "UNKNOWN", False, "request-name-not-given"), "unknown")
        self.assertEqual(h.verdict("name-open", "UNKNOWN", False, "request-name-not-given", for_a_name=True), "unknown")
        self.assertEqual(h.verdict("name-open", "UNKNOWN", False, "request-name-not-given", for_a_name=False), "UNEXPLAINED-UNKNOWN")
        self.assertEqual(h.verdict("name-open", "DENIED", False, "", for_a_name=False), "agreement")
        self.assertEqual(h.verdict("name-open", "DENIED", False, "", for_a_name=True), "FALSE-DENIAL")


class Requests(unittest.TestCase):

    def test_nothing_is_written(self):
        r = random.Random(1)
        for _ in range(3000):
            _, _, q = h.question(r, h.configuration(r))
            if q["verb"] == "impersonate" or not h.exists(q, ENDPOINTS):
                continue
            method, path, _ = h.http_request(q, ENDPOINTS)
            if "url" not in q and method not in ("GET", "HEAD"):
                self.assertIn("dryRun=All", path)


if __name__ == "__main__":
    unittest.main()
