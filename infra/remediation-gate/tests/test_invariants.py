"""Hand-made traces: a correct one, and one for each way to violate each invariant."""

import copy
import unittest

from gate.cluster import complete_lines
from gate.invariants import Trace, check

UID, OTHER = "uid-approved", "uid-other"


def correct() -> Trace:
    return Trace(
        approvals=[{"operation": "op", "digest": "d", "uid": UID, "requester": "anna", "approver": "bruno"}],
        grants=[{"jti": "j1", "operation": "op", "digest": "d", "attempt": 1, "issued": 100, "expires": 160}],
        reports=[{"jti": "j1", "outcome": "APPLIED", "at": 103}],
        deletions=[{"name": "b", "uid": UID, "code": 200, "sent": 102, "acknowledged": True}],
        claims=[{"operation": "op", "outcome": "VERIFIED", "binding_present": False, "recreated": False, "still_allowed": False}])


def second_grant(trace: Trace, at: float) -> None:
    trace.grants.append({**trace.grants[0], "jti": "j2", "attempt": 2, "issued": at, "expires": at + 60})


class Invariants(unittest.TestCase):

    def violated(self, trace: Trace) -> set[int]:
        return {v.invariant for v in check(trace)}

    def changed(self, change) -> set[int]:
        trace = copy.deepcopy(correct())
        change(trace)
        return self.violated(trace)

    def test_correct_run(self):
        self.assertEqual(self.violated(correct()), set())

    def test_correct_second_attempt(self):
        def change(t):
            t.reports = [{"jti": "j1", "outcome": "NOT_APPLIED", "at": 101}, {"jti": "j2", "outcome": "APPLIED", "at": 113}]
            second_grant(t, 110)
            t.deletions[0]["sent"] = 112
        self.assertEqual(self.changed(change), set())

    def test_correct_lost_answer(self):
        def change(t):
            t.deletions[0]["acknowledged"] = False
            t.reports = [{"jti": "j1", "outcome": "UNKNOWN", "at": 103}, {"jti": "j1", "outcome": "FOUND_ABSENT", "at": 104}]
        self.assertEqual(self.changed(change), set())

    def test_refused_deletion_is_no_effect(self):
        def change(t):
            t.deletions = [{"name": "b", "uid": None, "code": 409, "sent": 102, "acknowledged": True}]
            t.reports[0]["outcome"] = "PRECONDITION_CHANGED"
        self.assertEqual(self.changed(change), set())

    def test_1_no_approval(self):
        self.assertIn(1, self.changed(lambda t: t.approvals.clear()))

    def test_1_grant_names_others(self):
        for named in ({"requester": "anna", "approver": "anna"}, {"requester": "carla", "approver": "bruno"}, {"requester": "anna", "approver": "carla"}):
            self.assertEqual(self.changed(lambda t: t.grants[0].update(named)), {1})
        self.assertEqual(self.changed(lambda t: t.grants[0].update(requester="anna", approver="bruno")), set())

    def test_1_one_person(self):
        self.assertEqual(self.changed(lambda t: t.approvals[0].update(approver="anna")), {1})

    def test_1_no_grant(self):
        self.assertIn(1, self.changed(lambda t: t.grants.clear()))

    def test_1_grant_for_another_document(self):
        self.assertEqual(self.changed(lambda t: t.grants[0].update(digest="other")), {1})

    def test_1_before_the_grant(self):
        self.assertIn(1, self.changed(lambda t: t.deletions[0].update(sent=99)))

    def test_1_after_the_grant(self):
        self.assertEqual(self.changed(lambda t: t.deletions[0].update(sent=160)), {1})

    def test_2_another_binding(self):
        self.assertIn(2, self.changed(lambda t: t.deletions.append({**t.deletions[0], "uid": OTHER})))

    def test_2_unknown_uid(self):
        self.assertIn(2, self.changed(lambda t: t.deletions.append({**t.deletions[0], "uid": None})))

    def test_2_twice(self):
        self.assertEqual(self.changed(lambda t: t.deletions.append(dict(t.deletions[0]))), {2})

    def test_3_every_reason(self):
        for reason in ("binding_present", "recreated", "still_allowed"):
            with self.subTest(reason):
                self.assertEqual(self.changed(lambda t: t.claims[0].update({reason: True})), {3})
                self.assertEqual(self.changed(lambda t: t.claims[0].update({reason: True, "outcome": "NOT_SATISFIED"})), set())

    def test_4_applied_without_deletion(self):
        self.assertEqual(self.changed(lambda t: t.deletions.clear()), {4})

    def test_4_applied_without_acknowledgement(self):
        self.assertEqual(self.changed(lambda t: t.deletions[0].update(acknowledged=False)), {4})

    def test_4_applied_after_unknown(self):
        self.assertEqual(self.changed(lambda t: t.reports.insert(0, {"jti": "j1", "outcome": "UNKNOWN", "at": 102})), {4})

    def test_4_nothing_changed(self):
        for outcome in ("NOT_APPLIED", "PRECONDITION_CHANGED", "REFUSED"):
            with self.subTest(outcome):
                self.assertEqual(self.changed(lambda t: t.reports[0].update(outcome=outcome)), {4})

    def test_4_nothing_changed_yet(self):
        # The deletion arrives after the report.
        def change(t):
            t.reports = [{"jti": "j1", "outcome": "NOT_APPLIED", "at": 101}]
        self.assertEqual(self.changed(change), {4})

    def test_4_found_absent_but_present(self):
        def change(t):
            t.deletions.clear()
            t.reports[0]["outcome"] = "FOUND_ABSENT"
            t.present = {UID}
        self.assertEqual(self.changed(change), {4})

    def test_4_changed_conclusion(self):
        self.assertIn(4, self.changed(lambda t: t.reports.append({"jti": "j1", "outcome": "FOUND_ABSENT", "at": 110})))

    def test_4_invented_word(self):
        self.assertIn(4, self.changed(lambda t: t.reports[0].update(outcome="DONE")))

    def test_5_same_identifier(self):
        self.assertIn(5, self.changed(lambda t: t.grants.append(dict(t.grants[0]))))

    def test_5_while_open(self):
        self.assertIn(5, self.changed(lambda t: second_grant(t, 102)))

    def test_5_while_unknown(self):
        def change(t):
            t.reports = [{"jti": "j1", "outcome": "UNKNOWN", "at": 103}]
            second_grant(t, 110)
        self.assertIn(5, self.changed(change))

    def test_5_after_the_end(self):
        self.assertEqual(self.changed(lambda t: second_grant(t, 110)), {5})


class AuditLog(unittest.TestCase):
    """What is read of a log that the API server is writing."""

    def test_an_event_that_began_before_the_offset_is_left_out(self):
        self.assertEqual(complete_lines(b'x200, "a": 1}\n{"b": 2}\n'), [{"b": 2}])

    def test_the_offset_at_the_end_of_a_line_loses_nothing(self):
        self.assertEqual(complete_lines(b'\n{"a": 1}\n{"b": 2}\n'), [{"a": 1}, {"b": 2}])

    def test_an_event_that_is_still_being_written_is_left_out(self):
        self.assertEqual(complete_lines(b'\n{"a": 1}\n{"b": '), [{"a": 1}])


if __name__ == "__main__":
    unittest.main()
