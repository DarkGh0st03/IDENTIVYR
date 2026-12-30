package io.identivyr.app.approvalauthority.web;

import io.identivyr.app.approvalauthority.persistence.LedgerView;
import io.identivyr.app.approvalauthority.persistence.LedgerView.Entry;
import io.identivyr.app.approvalauthority.persistence.LedgerView.Records;
import io.identivyr.app.approvalauthority.web.DecisionAuthorization.Role;
import io.identivyr.evidence.Checkpoint;
import io.identivyr.evidence.IntegrityReport;
import io.identivyr.evidence.LedgerHash;
import java.util.Map;
import java.util.Optional;
import java.util.regex.Pattern;
import org.springframework.dao.DataAccessException;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.core.oidc.user.OidcUser;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/**
 * The records of the authority's own ledger, and the verification of their chain (UIR-013). For the people of the other pages,
 * and with the same protection. Nothing here changes or records anything.
 */
@RestController
class LedgerPages {

    static final String LEDGER = "/approval/ledger";
    static final String VERIFICATION = LEDGER + "/verification";
    private static final Pattern NUMBER = Pattern.compile("[1-9][0-9]{0,15}");
    private static final Pattern INVISIBLE = Pattern.compile("[\\p{Cf}\\p{Zl}\\p{Zp}]");
    /** 2^53 - 1: no ledger goes further. */
    private static final long MAX_NUMBER = 9_007_199_254_740_991L;

    private static final Map<String, String> ACTIONS = Map.ofEntries(
            Map.entry("approval.operation.submitted", "Submitted by the core"),
            Map.entry("approval.operation.confirmed", "Confirmed by its requester"),
            Map.entry("approval.operation.approved", "Approved"),
            Map.entry("approval.operation.rejected", "Rejected"),
            Map.entry("approval.operation.withdrawn", "Withdrawn"),
            Map.entry("approval.operation.revoked", "Approval revoked"),
            Map.entry("approval.halt.set", "All grants halted"),
            Map.entry("approval.halt.lifted", "Grants resumed"),
            Map.entry("approval.grant.issued", "Grant issued"),
            Map.entry("approval.attempt.reported", "Outcome reported by the executor"),
            Map.entry("approval.decision.denied", "Decision refused"),
            Map.entry("approval.checkpoint.rejected", "Position of the core's ledger refused"));

    private final LedgerView ledger;
    private final DecisionAuthorization authorization;

    LedgerPages(LedgerView ledger, DecisionAuthorization authorization) {
        this.ledger = ledger;
        this.authorization = authorization;
    }

    @GetMapping(path = LEDGER, produces = MediaType.TEXT_HTML_VALUE)
    ResponseEntity<String> records(@RequestParam(required = false) String before, @AuthenticationPrincipal OidcUser user) {
        if (before != null && number(before).isEmpty()) {
            return malformed("A page is found by an event number, from 1.");
        }
        boolean approver = authorization.roles(user).contains(Role.APPROVER);
        Records records = ledger.before(before == null ? Long.MAX_VALUE : number(before).get(), approver);
        Page page = Page.start("Recorded decisions");
        page.html("<p>What this authority recorded, newest first: requests, decisions, grants, and the outcomes that the executor reported. "
                + "People are shown by the identifier of their account. The authority does not record who reads this page.</p>"
                + "<p class=\"notice\">A deletion is shown as the executor reported it. The executor's own ledger is not here, nor is that of the core. "
                + "This list was not verified: <a href=\"" + VERIFICATION + "\">verify the chain</a>.</p>");
        if (records.missing()) {
            page.html("<p class=\"notice\"><strong>Records are missing here.</strong> Their numbers do not follow each other. "
                    + "Verify the chain, and rely on nothing until the cause is known.</p>");
        }
        if (records.last() == 0) {
            page.html("<p>").html(records.end() == 0 ? "Nothing was recorded yet." : "There is nothing before this number.").html("</p>");
        } else {
            page.html("<p>Numbers ").text(records.last()).html(" to ").text(records.first()).html(". The newest is ").text(records.end()).html(".");
            if (records.withheld() > 0) {
                page.html(" ").text(records.withheld()).html(records.withheld() == 1 ? " of them is" : " of them are").html(
                        " not shown: refused decisions, refused positions of the core's ledger, and kinds of record that this page does not know, are for people who approve.");
            }
            page.html("</p>");
            table(page, records, approver);
        }
        page.html("<p>");
        if (records.last() != 0 && records.last() < records.end()) {
            page.html("<a href=\"" + LEDGER + "\">Newest</a> ");
        }
        if (records.first() > 1) {
            page.html("<a href=\"" + LEDGER + "?before=").text(records.first()).html("\">Older than ").text(records.first()).html("</a> ");
        }
        return page(HttpStatus.OK, page.html("</p>"));
    }

    private static void table(Page page, Records records, boolean approver) {
        page.html("<div class=\"scroll\" tabindex=\"0\" role=\"region\" aria-label=\"Records, scrollable\"><table><thead><tr>"
                + "<th scope=\"col\">Number</th><th scope=\"col\">Time (UTC)</th><th scope=\"col\">What</th><th scope=\"col\">Outcome</th>"
                + "<th scope=\"col\">By</th><th scope=\"col\">Operation</th></tr></thead><tbody>");
        for (Entry e : records.entries()) {
            page.html("<tr><td>").text(e.sequence()).html("</td><td>").text(e.occurredAt()).html("</td><td>")
                    .text(ACTIONS.getOrDefault(e.eventType(), e.eventType()));
            e.recorded().ifPresent(r -> page.html("<details><summary>Details of ").text(e.sequence()).html("</summary>").text(e.eventType())
                    .html("<br>").text(visible(r.content())).html("<br>SHA-256 ").text(r.hash()).html("</details>"));
            page.html("</td><td>").text(outcome(e.outcome())).html("</td><td>").text(visible(e.actor().orElse("Shown to people who approve"))).html("</td><td>");
            e.operation().ifPresentOrElse(id -> page.html("<a href=\"/approval/operations/").text(id).html("\">").text(visible(id)).html("</a>"),
                    () -> page.html("None"));
            page.html("</td></tr>");
        }
        page.html("</tbody></table></div>");
    }

    /** A character that reorders or hides the text around it is shown by its code: the database may hold anything. */
    private static String visible(String value) {
        return INVISIBLE.matcher(value).replaceAll(m -> "[U+%04X]".formatted(m.group().codePointAt(0)));
    }

    private static String outcome(String outcome) {
        return switch (outcome) {
            case "SUCCESS" -> "Recorded";
            case "DENIED" -> "Refused";
            case "FAILURE" -> "Did not complete";
            default -> outcome;
        };
    }

    /** Reads the whole ledger each time it is opened. The position, if any, is one that this page gave earlier. */
    @GetMapping(path = VERIFICATION, produces = MediaType.TEXT_HTML_VALUE)
    ResponseEntity<String> verify(@RequestParam(required = false) String sequence, @RequestParam(required = false) String hash) {
        boolean asked = !(blank(sequence) && blank(hash));
        Checkpoint checkpoint = null;
        if (asked) {
            Optional<Long> number = blank(sequence) ? Optional.empty() : number(sequence);
            if (number.isEmpty() || blank(hash) || !hash.matches("[0-9a-f]{64}")) {
                return malformed("A position is an event number, from 1, and a hash of 64 characters, 0-9 and a-f. Give both or neither.");
            }
            checkpoint = new Checkpoint(number.get(), LedgerHash.ofHex(hash));
        }
        IntegrityReport report = ledger.verify(checkpoint);
        Page page = Page.start("Verification of the records");
        page.html("<p class=\"notice\"><strong>").html(verdict(report, asked)).html("</strong></p><p>Verified at ").text(report.verifiedAt())
                .html(", ").text(report.eventCount()).html(" records. Later ones are not covered.</p>");
        if (!report.findings().isEmpty()) {
            page.html("<h2>Problems</h2><ul>");
            report.findings().forEach(f -> page.html("<li>Record ").text(f.sequence()).html(": ").text(f.kind()).html(". ").text(f.detail()).html("</li>"));
            page.html("</ul>");
            if (report.totalFindings() > report.findings().size()) {
                page.html("<p>").text(report.totalFindings()).html(" problems in all. Only the first ").text(report.findings().size()).html(" are listed.</p>");
            }
        }
        page.html("<h2>What this check shows and what it does not</h2><ul><li>An intact chain does not mean that what the records say is true, or "
                + "that everything was recorded: an authority under someone else's control can record false decisions in an intact chain.</li>");
        IntegrityReport.LIMITATIONS.forEach(l -> page.html("<li>").text(l).html("</li>"));
        page.html("</ul>");
        if (report.verified() && report.lastSequence() > 0) {
            page.html("<h2>Position to write down outside the database</h2><table><tbody>").row("Event number", report.lastSequence())
                    .row("Its hash", report.lastHash().hex()).html("</tbody></table>");
        }
        page.html("<h2>Compare with a position</h2><p>One that this page gave earlier makes the check stronger. Every check reads all the records.</p>"
                + "<form method=\"get\" action=\"" + VERIFICATION + "\"><p><label>Event number <input name=\"sequence\" inputmode=\"numeric\" "
                + "autocomplete=\"off\"></label></p><p><label>Its hash <input name=\"hash\" autocomplete=\"off\" spellcheck=\"false\"></label></p>"
                + "<button type=\"submit\">Verify again</button></form><p><a href=\"" + LEDGER + "\">Recorded decisions</a></p>");
        return page(HttpStatus.OK, page);
    }

    private static String verdict(IntegrityReport report, boolean asked) {
        if (!report.verified()) {
            return "The chain is not intact" + (asked ? ", or it is not the one of your position" : "") + ". Rely on nothing until the cause is known, "
                    + "and keep a copy of the database before anything is repaired.";
        }
        return asked ? "The chain is intact and contains your position." : "The chain is intact, compared only with itself.";
    }

    @ExceptionHandler
    ResponseEntity<String> unreadable(LedgerView.UnreadableException e) {
        return page(HttpStatus.SERVICE_UNAVAILABLE, Page.start("Not shown").html("<p class=\"notice\">The records cannot be read as they are stored. Nothing can be "
                + "concluded from this page: <a href=\"" + VERIFICATION + "\">verify the chain</a>.</p>"));
    }

    @ExceptionHandler
    ResponseEntity<String> busy(LedgerView.BusyException e) {
        return page(HttpStatus.SERVICE_UNAVAILABLE, Page.start("Not verified").html("<p class=\"notice\">Another verification is running. Try again when it has "
                + "ended. Nothing was concluded.</p><p><a href=\"" + LEDGER + "\">Recorded decisions</a></p>"));
    }

    @ExceptionHandler
    ResponseEntity<String> unavailable(DataAccessException e) {
        return ApprovalPages.html(HttpStatus.SERVICE_UNAVAILABLE, ApprovalPages.message("Not available", "The authority cannot read its records now. Nothing was concluded."));
    }

    private static ResponseEntity<String> malformed(String text) {
        return page(HttpStatus.BAD_REQUEST, Page.start("Not read").html("<p class=\"notice\">").html(text).html(" Nothing was read.</p><p><a href=\"" + LEDGER
                + "\">Recorded decisions</a></p>"));
    }

    private static boolean blank(String value) {
        return value == null || value.isEmpty();
    }

    /** A parameter given twice comes here with a comma, which is no number either. */
    private static Optional<Long> number(String value) {
        return NUMBER.matcher(value).matches() ? Optional.of(Long.parseLong(value)).filter(n -> n <= MAX_NUMBER) : Optional.empty();
    }

    private static ResponseEntity<String> page(HttpStatus status, Page page) {
        return ApprovalPages.html(status, page.html("<p><a href=\"/approval\">All operations</a></p>").end());
    }
}
