"""UIR-013: deliberate faults of the pages with the authority's records, for mutate.py.

  JAVA_HOME=JDK25 python3 tools/mutation/mutate.py . tools/mutation/ledger_pages.py 3 -pl apps/approval-authority-app -am verify -Dtest=NONE \
      '-Dit.test=LedgerPagesIT,LedgerViewIT' -Dfailsafe.skipAfterFailureCount=1

Needs Docker.
"""
A = 'apps/approval-authority-app/src/main/java/io/identivyr/app/approvalauthority/'
VIEW, PAGES, VERIFY, SIGN_IN = A + 'persistence/LedgerView.java', A + 'web/LedgerPages.java', A + 'persistence/LedgerVerification.java', A + 'web/WebSecurityConfiguration.java'

M = [(n, f, a, b, 'killed') for n, f, a, b in [
    # Who sees what
    ('everyone-approves', PAGES, 'authorization.roles(user).contains(Role.APPROVER)', 'true'),
    ('nobody-approves', PAGES, 'authorization.roles(user).contains(Role.APPROVER)', 'false'),
    ('refusals-shown', VIEW, 'if (!approver && !halt && !OF_THE_OPERATIONS.contains(e.eventType()))', 'if (false)'),
    ('only-known-refusals-hidden', VIEW, '!OF_THE_OPERATIONS.contains(e.eventType()))',
     '(e.eventType().equals("approval.decision.denied") || e.eventType().equals("approval.checkpoint.rejected")))'),
    ('refusals-hidden-from-approvers', VIEW, 'if (!approver && !halt', 'if (!halt'),
    ('halts-hidden', VIEW, 'if (!approver && !halt && ', 'if (!approver && '),
    ('who-halted-shown', VIEW, 'approver || !halt ? Optional.of(e.actor().id()) : Optional.empty()', 'Optional.of(e.actor().id())'),
    ('who-hidden-from-approvers', VIEW, 'approver || !halt ? ', '!halt ? '),
    ('content-shown-to-everyone', VIEW, 'approver ? Optional.of(new Recorded', 'true ? Optional.of(new Recorded'),
    ('hidden-records-not-said', PAGES, 'records.withheld() > 0', 'false'),
    ('hidden-records-said-to-all', PAGES, 'records.withheld() > 0', 'true'),
    ('hidden-records-miscounted', VIEW, 'events.size() - entries.size()', 'PAGE - entries.size()'),
    ('one-hidden-in-the-plural', PAGES, 'records.withheld() == 1', 'false'),
    ('withdrawn-hidden', VIEW, '"approval.operation.withdrawn", ', ''),
    ('rejected-hidden', VIEW, '"approval.operation.rejected", ', ''),
    ('revoked-hidden', VIEW, ' "approval.operation.revoked",', ''),
    # The list
    ('two-pictures', VIEW, 'connection.setTransactionIsolation(Connection.TRANSACTION_REPEATABLE_READ);', ''),
    ('oldest-first', VIEW, 'ORDER BY sequence DESC LIMIT', 'ORDER BY sequence LIMIT'),
    ('before-included', VIEW, 'WHERE sequence < ?', 'WHERE sequence <= ?'),
    ('before-ignored', PAGES, 'before == null ? Long.MAX_VALUE : number(before).get()', 'Long.MAX_VALUE'),
    ('longer-pages', VIEW, 'PAGE = 50', 'PAGE = 60'),
    ('next-page-skips-one', PAGES, '?before=").text(records.first())', '?before=").text(records.first() - 1)'),
    ('older-than-the-first', PAGES, 'records.first() > 1', 'records.first() > 0'),
    ('newest-always-offered', PAGES, 'records.last() != 0 && records.last() < records.end()', 'records.last() != 0'),
    ('newest-never-offered', PAGES, 'records.last() != 0 && records.last() < records.end()', 'false'),
    ('nothing-recorded-is-said-wrongly', PAGES, 'records.end() == 0 ? ', 'true ? '),
    ('end-of-the-page-as-the-newest', PAGES, 'The newest is ").text(records.end())', 'The newest is ").text(records.last())'),
    ('actor-as-stored', PAGES, 'text(visible(e.actor()', 'text((e.actor()'),
    ('content-as-stored', PAGES, 'visible(r.content())', 'r.content()'),
    ('content-as-markup', PAGES, '.text(visible(r.content()))', '.html(visible(r.content()))'),
    ('operation-as-stored', PAGES, 'text(visible(id))', 'text(id)'),
    ('operation-breaks-the-link', PAGES, 'href=\\"/approval/operations/").text(id)', 'href=\\"/approval/operations/").html(id)'),
    ('outcome-as-stored', PAGES, 'case "DENIED" -> "Refused"', 'case "DENIED" -> "DENIED"'),
    ('approved-as-confirmed', PAGES, '"approval.operation.approved", "Approved"', '"approval.operation.approved", "Confirmed"'),
    ('withdrawn-without-words', PAGES, 'Map.entry("approval.operation.withdrawn", "Withdrawn"),', ''),
    # What is not right
    ('missing-newest-unnoticed', VIEW, 'last != newest || ', ''),
    ('missing-in-the-middle-unnoticed', VIEW, ' || !events.isEmpty() && last - first + 1 != events.size()', ''),
    ('missing-oldest-unnoticed', VIEW, 'events.size() != Math.min(PAGE, newest) || ', ''),
    ('missing-not-said', PAGES, 'if (records.missing())', 'if (false)'),
    ('always-missing', PAGES, 'if (records.missing())', 'if (true)'),
    ('missing-end-unnoticed', VIEW, 'row.getLong(2) != end || row.wasNull()', 'false'),
    ('unreadable-as-forbidden', PAGES, '    @ExceptionHandler\n    ResponseEntity<String> unreadable', '    ResponseEntity<String> unreadable'),
    ('unreadable-left-to-chance', VIEW, 'throw new UnreadableException(); // the', 'throw e; // the'),
    ('unavailable-as-forbidden', PAGES, '    @ExceptionHandler\n    ResponseEntity<String> unavailable', '    ResponseEntity<String> unavailable'),
    ('number-too-large', PAGES, '.filter(n -> n <= MAX_NUMBER)', ''),
    ('number-from-zero', PAGES, '"[1-9][0-9]{0,15}"', '"[0-9]{1,16}"'),
    # The verification
    ('position-ignored', VIEW, 'LedgerVerification.verify(connection, checkpoint)', 'LedgerVerification.verify(connection)'),
    ('position-ignored-below', VERIFY, 'new ChainVerifier(checkpoint, ', 'new ChainVerifier(null, '),
    ('always-intact', PAGES, 'if (!report.verified()) {', 'if (false) {'),
    ('position-said-without-one', PAGES, 'return asked ? "The chain is intact and', 'return true ? "The chain is intact and'),
    ('position-not-said', PAGES, 'return asked ? "The chain is intact and', 'return false ? "The chain is intact and'),
    ('blame-the-position-without-one', PAGES, '(asked ? ", or it', '(true ? ", or it'),
    ('position-of-a-broken-chain', PAGES, 'report.verified() && report.lastSequence() > 0', 'report.lastSequence() > 0'),
    ('problems-not-listed', PAGES, 'if (!report.findings().isEmpty())', 'if (false)'),
    ('kind-of-problem-not-said', PAGES, '.text(f.kind())', ''),
    ('more-problems-not-said', PAGES, 'report.totalFindings() > report.findings().size()', 'false'),
    ('half-a-position', PAGES, 'number.isEmpty() || blank(hash)', 'number.isEmpty() && blank(hash)'),
    ('limits-not-said', PAGES, 'IntegrityReport.LIMITATIONS.forEach', 'java.util.List.<String>of().forEach'),
    ('many-at-a-time', VIEW, 'new Semaphore(1)', 'new Semaphore(2)'),
    ('place-kept', VIEW, '            verification.release();\n', ''),
    ('busy-as-forbidden', PAGES, '    @ExceptionHandler\n    ResponseEntity<String> busy', '    ResponseEntity<String> busy'),
    # The way in
    ('sign-in-forgets-the-page', SIGN_IN, '|/ledger(/verification)?', ''),
    ('sign-in-forgets-the-verification', SIGN_IN, '/ledger(/verification)?', '/ledger'),
]]
