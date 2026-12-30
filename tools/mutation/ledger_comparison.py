"""Deliberate faults in the comparison of the ledger with the authority's positions (ADR-062), for mutate_module.py.

  IDV_LAB_PREBUILT_IMAGES=1 JAVA_HOME=JDK25 python3 tools/mutation/mutate_module.py apps/core-app tools/mutation/ledger_comparison.py

The command of the authority that writes the positions has its own test, DatabaseGuardIT.
"""

FAST = ["io.identivyr.app.core.persistence.LedgerComparisonIT"]
SLOW = ["io.identivyr.app.core.remediation.RemediationIT"]
COMPARE, LIST, COMMAND, SERVICE, SQL = ("LedgerComparisons.java", "LedgerPositions.java", "LedgerVerification.java", "RemediationService.java",
                                        "V14__idp_events_and_ledger_comparisons.sql")

FAULTS = [
    ("a broken chain is fine if the positions are", COMPARE, "            differences.add(Difference.CHAIN_NOT_VERIFIED);", "", "killed"),
    ("a position after the end is fine", COMPARE, "            differences.add(Difference.POSITION_NOT_REACHED);", "", "killed"),
    ("another event at a position is fine", COMPARE, "            differences.add(Difference.OTHER_EVENT);", "", "killed"),
    ("a list that was cut is the next starting point", COMPARE, "WHERE NOT list_cut ORDER BY", "ORDER BY", "killed"),
    ("only an equal list is a starting point", COMPARE, "WHERE NOT list_cut ORDER BY", "WHERE outcome <> 'DIFFERENT' ORDER BY", "killed"),
    ("a cut list is accepted without being asked", COMPARE, "if (cut && !accept) {", "if (false) {", "killed"),
    ("a cut list cannot be accepted", COMPARE, "if (cut && !accept) {", "if (cut) {", "killed"),
    ("nobody knows that it was accepted", COMPARE, 'payload.put("listAccepted", true);', "", "killed"),
    ("accepted also when nothing was missing", COMPARE, "first[0], cut && accept);", "first[0], accept);", "killed"),
    ("any word accepts", COMMAND, '!accept.equals("true") || positions == null', "positions == null", "killed"),
    ("accepting without a list is ignored", COMMAND, '!accept.equals("true") || positions == null', '!accept.equals("true")', "killed"),
    ("a shorter list is fine", COMPARE, "            differences.add(Difference.LIST_CUT);", "", "killed"),
    ("an empty list after a full one is fine", COMPARE, "if (!row.next() || row.getLong(1) == 0) {", "if (!row.next() || row.getLong(1) == 0 || list.isEmpty()) {", "killed"),
    ("the end of the list may change", COMPARE, "list.positions().size() >= row.getLong(1) && LedgerHash.of(row.getBytes(3)).equals(list.positions().get(row.getLong(2)))", "list.positions().size() >= row.getLong(1)", "killed"),
    ("nothing to compare is equal", COMPARE, "list.isEmpty() ? Result.NOTHING_TO_COMPARE : Result.EQUAL", "Result.EQUAL", "killed"),
    ("a difference is a success in the ledger", COMPARE, "comparison.result() == Result.DIFFERENT ? Outcome.FAILURE : Outcome.SUCCESS", "Outcome.SUCCESS", "killed"),
    ("the first difference is not the lowest", COMPARE, "first[0] = Math.min(first[0], left.keySet().iterator().next());", "first[0] = left.keySet().iterator().next();", "killed"),
    ("a position is sent after a bad comparison", COMPARE, "c.outcome <> 'DIFFERENT' AND e.sequence > ?", "e.sequence > ?", "killed"),
    ("a position is sent after an old comparison", COMPARE, "c.outcome <> 'DIFFERENT' AND e.sequence > ?", "c.outcome <> 'DIFFERENT' AND ? >= 0", "killed"),
    ("a list without its end is a list", LIST, 'throw new InvalidException("the list has no end");', "return new LedgerPositions(positions);", "killed"),
    ("the number at the end is not checked", LIST, 'if (line.equals("end " + positions.size())) {', 'if (line.startsWith("end ")) {', "killed"),
    ("something after the end is fine", LIST, "if (lines.readLine() != null) {", "if (false) {", "killed"),
    ("the order is not checked", LIST, "|| !positions.isEmpty() && Long.parseLong(m.group(1)) <= positions.lastKey()", "", "killed"),
    ("any first line is fine", LIST, "if (!FORMAT.equals(lines.readLine())) {", "if (lines.readLine() == null) {", "killed"),
    ("a difference ends with 0", COMMAND, "            return 1; // Also", "            return 0; // Also", "killed"),
    ("a difference that is not recorded was not done", COMMAND, "if (comparison.result() == Result.DIFFERENT) {", "if (recorded && comparison.result() == Result.DIFFERENT) {", "killed"),
    ("equal and not recorded ends with 0", COMMAND, "return !recorded ? 2 :", "return", "killed"),
    ("nothing to compare ends with 0", COMMAND, "comparison.result() == Result.EQUAL ? 0 : 3", "0", "killed"),
    ("a list that cannot be read is a difference", COMMAND, '''.reason("positions-not-readable");
            return 2;''', '''.reason("positions-not-readable");
            return 1;''', "killed"),
    ("the core sends nothing after a comparison", SERVICE, "if (!moved && acknowledged > 0 && !comparisons.goodAfter(acknowledged)) {", "if (!moved && acknowledged > 0) {", "killed"),
    ("a comparison can be changed", SQL, '''CREATE TRIGGER ledger_comparison_no_update_or_delete BEFORE UPDATE OR DELETE ON ledger_comparison
    FOR EACH ROW EXECUTE FUNCTION administration_reject_modification();
''', "", "killed"),
    ("a comparison without its event is recorded", SQL, "l.event_type = 'ledger.compared') THEN", "l.event_type = 'ledger.compared') AND false THEN", "killed"),
]
