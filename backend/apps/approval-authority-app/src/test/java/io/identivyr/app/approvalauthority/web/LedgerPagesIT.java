package io.identivyr.app.approvalauthority.web;

import static io.identivyr.app.approvalauthority.support.Authority.APPROVER;
import static io.identivyr.app.approvalauthority.support.Authority.CORE;
import static io.identivyr.app.approvalauthority.support.Authority.EXECUTOR;
import static io.identivyr.app.approvalauthority.support.Authority.REQUESTER;
import static io.identivyr.app.approvalauthority.support.Authority.checkpoint;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.identivyr.app.approvalauthority.operation.OperationService;
import io.identivyr.app.approvalauthority.operation.Person;
import io.identivyr.app.approvalauthority.operation.Refusal;
import io.identivyr.app.approvalauthority.operation.Refusal.Reason;
import io.identivyr.app.approvalauthority.support.Authority;
import io.identivyr.app.approvalauthority.support.AuthorityRuntime;
import io.identivyr.app.approvalauthority.support.Browser;
import io.identivyr.app.approvalauthority.support.LocalIdentityProvider.Login;
import io.identivyr.app.approvalauthority.support.LocalIdentityProvider.Userinfo;
import io.identivyr.approval.AttemptOutcome;
import io.identivyr.approval.RoleBindingDeletion;
import io.identivyr.testsupport.api.ShowsApi;
import java.net.http.HttpResponse;
import java.sql.Connection;
import java.sql.DriverManager;
import java.time.Duration;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.regex.MatchResult;
import java.util.regex.Pattern;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;

/** The authority's records and their verification, over HTTP: who sees what, and what the pages never claim. */
@ShowsApi(value = {"GET /approval/ledger", "GET /approval/ledger/verification"}, also = {"GET /approval/ledger* 4*", "GET /approval/ledger* 503"},
        except = "* 429") // RequestLimitsIT
class LedgerPagesIT extends AuthorityRuntime {

    private static final String LEDGER = ORIGIN + "/approval/ledger";
    private static final String VERIFICATION = LEDGER + "/verification";
    private static final String REQUEST = "remediation-requester";
    private static final String APPROVE = "remediation-approver";
    private static final Pattern NUMBER = Pattern.compile("<tr><td>([0-9]+)</td>");
    private static final String REPLICA = "SET session_replication_role = replica; SET search_path = approval; ";

    @Autowired
    private OperationService operations;

    @BeforeEach
    void start() {
        DATABASE.reset();
        CLOCK.reset();
        IDP.userinfo = Userinfo.NORMAL;
        IDP.redirectedKeys = false;
    }

    // --- What was recorded

    @Test
    @DisplayName("The whole way of a deletion is there, newest first, with who did what and the outcome that the executor reported")
    void theWholeWayIsThere() {
        RoleBindingDeletion o = concluded();
        String page = page(approver(), LEDGER);
        assertThat(numbers(page)).containsExactly(5L, 4L, 3L, 2L, 1L);
        assertThat(page).containsSubsequence("Outcome reported by the executor", EXECUTOR, "Grant issued", EXECUTOR, "Approved", APPROVER,
                "Confirmed by its requester", REQUESTER, "Submitted by the core", CORE);
        assertThat(page).contains("Numbers 5 to 1. The newest is 5.", "href=\"/approval/operations/" + o.operationId() + "\">" + o.operationId(),
                "&quot;outcome&quot;:&quot;APPLIED&quot;",
                DATABASE.superuser("SELECT to_char(occurred_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS') FROM approval.ledger_event WHERE sequence = 5"));
        assertThat(page).contains("does not record who reads this page", "as the executor reported it", "This list was not verified",
                "href=\"/approval/ledger/verification\"");
        assertThat(page).doesNotContain("intact", "Older than", ">Newest<", "not shown:", "Records are missing");
        assertThat(DATABASE.superuser("SELECT encode(hash, 'hex') FROM approval.ledger_event").lines()).hasSize(5).allSatisfy(h -> assertThat(page).contains(h));
        assertThat(last()).as("reading records nothing").isEqualTo(5);
    }

    @Test
    @DisplayName("The other decisions have their words too")
    void theOtherDecisions() {
        RoleBindingDeletion withdrawn = submitted();
        operations.withdraw(person(REQUESTER), withdrawn.operationId(), withdrawn.digest());
        RoleBindingDeletion rejected = confirmed();
        operations.reject(person(APPROVER), rejected.operationId(), rejected.digest());
        RoleBindingDeletion revoked = confirmed();
        operations.approve(person(APPROVER), revoked.operationId(), revoked.digest());
        operations.revoke(person(APPROVER), revoked.operationId(), revoked.digest());
        halt();
        refusals(revoked);
        String page = page(approver(), LEDGER);
        assertThat(page).contains("<td>Withdrawn<", "<td>Rejected<", "<td>Approval revoked<", "<td>All grants halted<", "<td>Grants resumed<",
                "<td>Decision refused<", "<td>Position of the core&#39;s ledger refused<", "<td>Refused</td>", "<td>Recorded</td>", "<td>None</td>");
        assertThat(page).doesNotContain("<td>approval.");
        assertThat(page(requester(), LEDGER)).contains("<td>Withdrawn<", "<td>Rejected<", "<td>Approval revoked<", "<td>Approved<", "2 of them are not shown:");
    }

    @Test
    @DisplayName("Who does not approve sees no refusal, no content, and not who halted, and reads how many records are left out")
    void aRequesterSeesLess() {
        RoleBindingDeletion o = concluded();
        halt();
        refusals(o);
        String page = page(requester(), LEDGER);
        assertThat(numbers(page)).containsExactly(7L, 6L, 5L, 4L, 3L, 2L, 1L);
        assertThat(page).contains("Numbers 9 to 1. The newest is 9.", "2 of them are not shown:", "All grants halted", "Grants resumed");
        assertThat(page.split("<td>Shown to people who approve</td>", -1)).as("two halts").hasSize(3);
        assertThat(page).doesNotContain("<details", "SHA-256", "Decision refused", "Position of the core", "approval.decision", "HALTER", "33333333-dddd-4eee-8fff-4444444444ff",
                "self_approval", "<td>9<", "<td>8<");

        String approver = page(approver(), LEDGER);
        assertThat(numbers(approver)).hasSize(9);
        assertThat(approver).contains("33333333-dddd-4eee-8fff-4444444444ff").doesNotContain("not shown:", "Shown to people who approve");
        assertThat(numbers(page(signedIn(REQUESTER, REQUEST, APPROVE), LEDGER))).as("both roles").hasSize(9);
    }

    @Test
    @DisplayName("One record that is left out is said in the singular, and a kind that nobody foresaw is left out too")
    void oneRecordLeftOut() {
        submitted();
        DATABASE.superuser(REPLICA + "UPDATE ledger_event SET event_type = 'approval.something.new'");
        assertThat(page(requester(), LEDGER)).contains("1 of them is not shown:").doesNotContain("something");
        assertThat(page(approver(), LEDGER)).contains("<td>approval.something.new<");
    }

    @Test
    @DisplayName("Fifty numbers a page, counted before anything is left out, and nothing is lost between pages while records are added")
    void pages() {
        RoleBindingDeletion o = submitted();
        for (int i = 0; i < 120; i++) {
            if (i % 3 == 0) {
                operations.recordDenied(APPROVER, o.operationId(), Reason.SELF_APPROVAL);
            } else {
                operations.halt(person(APPROVER), i % 3 == 1);
            }
        }
        assertThat(last()).isEqualTo(121);
        for (Browser browser : List.of(approver(), requester())) {
            String first = page(browser, LEDGER);
            long end = last();
            assertThat(first).contains("Numbers " + end + " to " + (end - 49) + ". The newest is " + end + ".", "?before=" + (end - 49) + "\"")
                    .doesNotContain(">Newest<", "Records are missing");
            operations.halt(person(APPROVER), true);
            operations.halt(person(APPROVER), false);
            String second = page(browser, LEDGER + "?before=" + (end - 49));
            assertThat(second).contains("Numbers " + (end - 50) + " to " + (end - 99) + ". The newest is " + last() + ".", ">Newest<")
                    .doesNotContain("Records are missing");
            String third = page(browser, LEDGER + "?before=" + (end - 99));
            assertThat(third).contains(" to 1. The newest is ").doesNotContain("Older than", "Records are missing");
        }
        assertThat(numbers(page(approver(), LEDGER))).hasSize(50);
    }

    @Test
    @DisplayName("An empty ledger, and a number before which there is nothing")
    void nothing() {
        assertThat(page(approver(), LEDGER)).contains("Nothing was recorded yet.").doesNotContain("<table", "Older than", ">Newest<", "Records are missing");
        submitted();
        assertThat(page(approver(), LEDGER + "?before=1")).contains("There is nothing before this number.").doesNotContain("Records are missing", "yet.");
        assertThat(page(approver(), LEDGER + "?before=9007199254740991")).contains("Numbers 1 to 1.").doesNotContain("Records are missing");
    }

    // --- What is not right

    @ParameterizedTest
    @ValueSource(strings = {"before=", "before=0", "before=-1", "before=01", "before=1.5", "before=1e3", "before=9007199254740992",
            "before=9999999999999999999", "before=%3Cb%3E", "before=1%27", "before=3&before=2"})
    @DisplayName("A malformed number reads nothing, and is not repeated")
    void aMalformedNumber(String query) {
        submitted();
        HttpResponse<String> answer = approver().get(LEDGER + "?" + query);
        assertThat(answer.statusCode()).isEqualTo(400);
        assertThat(answer.body()).contains("Nothing was read.").doesNotContain("<b>", "&lt;b", "Submitted", "9999999999");
    }

    @Test
    @DisplayName("Missing records are said, wherever they were")
    void missingRecords() {
        for (int i = 0; i < 60; i++) {
            operations.halt(person(APPROVER), i % 2 == 0);
        }
        Browser approver = approver();
        DATABASE.superuser(REPLICA + "DELETE FROM ledger_event WHERE sequence = 55");
        assertThat(page(approver, LEDGER + "?before=56")).as("fifty that follow each other, and the newest is not there").contains("Numbers 54 to 5.",
                "Records are missing here.");
        DATABASE.superuser(REPLICA + "DELETE FROM ledger_event WHERE sequence = 30");
        assertThat(page(approver, LEDGER)).contains("Records are missing here.");
        assertThat(page(approver, LEDGER + "?before=30")).doesNotContain("Records are missing");
        assertThat(page(approver, LEDGER + "?before=31")).as("the newest of the page").contains("Records are missing here.");
        DATABASE.superuser(REPLICA + "DELETE FROM ledger_event WHERE sequence < 5");
        assertThat(page(approver, LEDGER + "?before=20")).as("the oldest").contains("Records are missing here.");
    }

    @Test
    @DisplayName("A ledger whose end does not match, or a record that cannot be read, is not shown: the page sends to the verification")
    void whatCannotBeRead() {
        concluded();
        Browser approver = approver();
        for (String damage : List.of("DELETE FROM ledger_event WHERE sequence = 5", "DELETE FROM ledger_event",
                "UPDATE ledger_event SET actor_id = E'<x>\\n' WHERE sequence = 3")) {
            DATABASE.superuser(REPLICA + damage);
            HttpResponse<String> answer = approver.get(LEDGER);
            assertThat(answer.statusCode()).as(damage).isEqualTo(503);
            assertThat(answer.body()).contains("cannot be read as they are stored", "href=\"/approval/ledger/verification\"").doesNotContain("Submitted", "&lt;x");
            HttpResponse<String> verified = approver.get(VERIFICATION);
            assertThat(verified.statusCode()).isEqualTo(200);
            assertThat(verified.body()).as(damage).contains("The chain is not intact.");
            DATABASE.reset();
            concluded();
        }
    }

    @Test
    @DisplayName("What the database holds is shown as text, and nothing in it hides or reorders the rest")
    void storedTextIsText() {
        submitted();
        DATABASE.superuser(REPLICA + "UPDATE ledger_event SET actor_id = U&'<b>x\\202Ey', payload = U&'{\"<i>\\200B\\2028\"}', target_id = U&'\"><u>\\2066'");
        String page = page(approver(), LEDGER);
        assertThat(page).contains("&lt;b&gt;x[U+202E]y", "&lt;i&gt;[U+200B][U+2028]", "&lt;u&gt;[U+2066]</a>")
                .doesNotContain("<b>", "<i>", "<u>", "\u202e", "\u200b", "\u2028").contains("/approval/operations/&quot;&gt;");
    }

    @Test
    @DisplayName("Without the database both pages say so")
    void withoutTheDatabase() {
        Browser approver = approver();
        DATABASE.superuser("ALTER SCHEMA approval RENAME TO hidden");
        try {
            for (String url : List.of(LEDGER, VERIFICATION)) {
                HttpResponse<String> answer = approver.get(url);
                assertThat(answer.statusCode()).isEqualTo(503);
                assertThat(answer.body()).contains("cannot read its records now", "Nothing was concluded");
            }
        } finally {
            DATABASE.superuser("ALTER SCHEMA hidden RENAME TO approval");
        }
        assertThat(page(approver, VERIFICATION)).as("a verification that failed leaves the place free").contains("The chain is intact");
    }

    // --- Verification

    @Test
    @DisplayName("Intact on its own, intact with a position, and the page says which, and what neither shows")
    void intact() {
        concluded();
        Browser requester = requester();
        String page = page(requester, VERIFICATION);
        String hash = DATABASE.superuser("SELECT encode(last_hash, 'hex') FROM approval.ledger_head");
        assertThat(page).contains("The chain is intact, compared only with itself.", ", 5 records.", "does not mean that what the records say is true",
                "Without an external checkpoint", "<td>5</td>", hash).doesNotContain("contains your position", "<h2>Problems");
        assertThat(page(requester, VERIFICATION + "?sequence=&hash=")).as("the form sent empty").contains("compared only with itself");
        submitted();
        assertThat(page(requester, VERIFICATION + "?sequence=5&hash=" + hash)).contains("The chain is intact and contains your position.", ", 6 records.")
                .doesNotContain("only with itself");
    }

    @Test
    @DisplayName("A position that is not in the chain, and a changed record, are not intact")
    void notIntact() {
        concluded();
        Browser approver = approver();
        String hash = DATABASE.superuser("SELECT encode(last_hash, 'hex') FROM approval.ledger_head");
        for (String position : List.of("sequence=4&hash=" + hash, "sequence=6&hash=" + hash, "sequence=5&hash=" + "0".repeat(64))) {
            assertThat(page(approver, VERIFICATION + "?" + position)).as(position).contains("The chain is not intact, or it is not the one of your position.",
                    "<h2>Problems", "keep a copy of the database").doesNotContain("is intact and", "Position to write down");
        }
        DATABASE.superuser(REPLICA + "UPDATE ledger_event SET actor_id = 'someone' WHERE sequence = 2");
        assertThat(page(approver, VERIFICATION)).contains("The chain is not intact. Rely on nothing", "<li>Record 2: HASH_MISMATCH. ").doesNotContain("your position");
    }

    @Test
    @DisplayName("Only the first problems are listed, and how many there are is said")
    void manyProblems() {
        for (int i = 0; i < 150; i++) {
            operations.halt(person(APPROVER), i % 2 == 0);
        }
        DATABASE.superuser(REPLICA + "UPDATE ledger_event SET actor_id = 'someone'");
        String page = page(approver(), VERIFICATION);
        assertThat(page).contains("150 problems in all. Only the first ");
        assertThat(page.split("<li>Record ", -1).length - 1).isLessThan(150);
    }

    @ParameterizedTest
    @ValueSource(strings = {"sequence=5", "hash=0000000000000000000000000000000000000000000000000000000000000000", "sequence=0&hash=H", "sequence=x&hash=H",
            "sequence=5&hash=00", "sequence=5&hash=HH", "sequence=5&hash=%3Cscript%3E", "sequence=5&sequence=6&hash=H", "sequence=5&hash=H&hash=H",
            "sequence=9007199254740992&hash=H"})
    @DisplayName("Half a position or a malformed one verifies nothing")
    void aMalformedPosition(String query) {
        HttpResponse<String> answer = approver().get(VERIFICATION + "?" + query.replace("H", "ab".repeat(32)));
        assertThat(answer.statusCode()).isEqualTo(400);
        assertThat(answer.body()).contains("Nothing was read.").doesNotContain("intact", "script");
    }

    @Test
    @DisplayName("One verification at a time; the second is told, and the place is free again afterwards")
    void oneAtATime() throws Exception {
        concluded();
        Browser one = approver();
        Browser two = requester();
        CompletableFuture<HttpResponse<String>> first;
        try (Connection owner = DriverManager.getConnection(DATABASE.url(), "approval_migrator", DATABASE.migratorPassword())) {
            owner.setAutoCommit(false);
            owner.createStatement().execute("SET ROLE approval_owner");
            owner.createStatement().execute("LOCK TABLE approval.ledger_event IN ACCESS EXCLUSIVE MODE");
            first = CompletableFuture.supplyAsync(() -> one.get(VERIFICATION));
            for (int i = 0; i < 100 && DATABASE.superuser("SELECT count(*) FROM pg_locks WHERE NOT granted").equals("0"); i++) {
                Thread.sleep(50);
            }
            HttpResponse<String> second = two.get(VERIFICATION);
            assertThat(second.statusCode()).isEqualTo(503);
            assertThat(second.body()).contains("Another verification is running").doesNotContain("intact");
            assertThat(first).isNotDone();
            owner.rollback();
        }
        assertThat(first.get().body()).contains("The chain is intact");
        assertThat(page(two, VERIFICATION)).contains("The chain is intact");
    }

    // --- Who

    @Test
    @DisplayName("Without a sign-in there is no page and no new session, and what followed the address is lost")
    void withoutSignIn() {
        submitted();
        for (String url : List.of(LEDGER, VERIFICATION)) {
            Browser nobody = new Browser();
            HttpResponse<String> answer = nobody.once(url + "?before=3&sequence=5&hash=" + "a".repeat(64));
            assertThat(answer.statusCode()).isEqualTo(302);
            assertThat(answer.headers().firstValue("Location").orElseThrow()).endsWith("/approval/sign-in/authority?to=" + url.substring(ORIGIN.length()));
            assertThat(answer.body()).doesNotContain("Submitted", "intact");
            assertThat(nobody.setCookies).isEmpty();
        }
    }

    @Test
    @DisplayName("After the sign-in the person is on the page that they asked for")
    void backToThePage() {
        for (String url : List.of(LEDGER, VERIFICATION)) {
            IDP.next(IDP.login(APPROVER, "ada", APPROVE));
            HttpResponse<String> answer = new Browser().get(url);
            assertThat(answer.statusCode()).isEqualTo(200);
            assertThat(answer.uri().toString()).isEqualTo(url);
        }
    }

    @Test
    @DisplayName("An account without a role sees nothing")
    void withoutARole() {
        submitted();
        for (String url : List.of(LEDGER, VERIFICATION)) {
            IDP.next(IDP.login(APPROVER, "ada"));
            HttpResponse<String> answer = new Browser().get(url);
            assertThat(answer.statusCode()).isEqualTo(403);
            assertThat(answer.body()).doesNotContain("Submitted", "intact");
        }
    }

    @Test
    @DisplayName("Under another host name there is nothing")
    void anotherHost() {
        for (String path : List.of("/approval/ledger", "/approval/ledger/verification")) {
            assertThat(approver().get("http://127.0.0.1:" + PORT + path).statusCode()).isEqualTo(401);
        }
    }

    @Test
    @DisplayName("An old MFA is enough to read, and the pages offer nothing that changes something")
    void nothingToPress() {
        concluded();
        Login l = IDP.login(APPROVER, "ada", APPROVE);
        IDP.next(new Login(l.subject(), l.name(), l.roles(), l.acr(), l.authenticatedAt().minus(Duration.ofMinutes(6)), l.issuer(), l.audience(), true, true));
        Browser browser = new Browser();
        assertThat(browser.get(ORIGIN + "/approval").body()).contains("href=\"/approval/ledger\">What was recorded, in order<");
        for (String url : List.of(LEDGER, VERIFICATION)) {
            HttpResponse<String> answer = browser.get(url);
            assertThat(answer.statusCode()).isEqualTo(200);
            assertThat(answer.body()).doesNotContain("method=\"post\"", "<script", "style=\"").doesNotContainPattern(" on[a-z]+=");
            assertThat(answer.headers().firstValue("Content-Security-Policy").orElseThrow()).contains("default-src 'none'", "form-action 'self'");
            assertThat(answer.headers().firstValue("Cache-Control").orElseThrow()).contains("no-store");
        }
    }

    // --- Help

    private static Browser approver() {
        return signedIn(APPROVER, APPROVE);
    }

    private static Browser requester() {
        return signedIn(REQUESTER, REQUEST);
    }

    private static Browser signedIn(String subject, String... roles) {
        IDP.next(IDP.login(subject, "name", roles));
        Browser browser = new Browser();
        assertThat(browser.get(ORIGIN + "/approval").statusCode()).isEqualTo(200);
        return browser;
    }

    private static String page(Browser browser, String url) {
        HttpResponse<String> answer = browser.get(url);
        assertThat(answer.statusCode()).as(answer.body()).isEqualTo(200);
        return answer.body();
    }

    private static List<Long> numbers(String page) {
        return NUMBER.matcher(page).results().map((MatchResult m) -> Long.parseLong(m.group(1))).toList();
    }

    private static long last() {
        return Long.parseLong(DATABASE.superuser("SELECT last_sequence FROM approval.ledger_head"));
    }

    private static Person person(String id) {
        return new Person(id, "name", CLOCK.instant(), CLOCK.instant().plusSeconds(10));
    }

    private void halt() {
        Person halter = person("33333333-dddd-4eee-8fff-4444444444ff");
        operations.halt(halter, true);
        operations.halt(halter, false);
    }

    /** Two records: a refused decision and a refused position of the core's ledger. */
    private void refusals(RoleBindingDeletion o) {
        operations.recordDenied(REQUESTER, o.operationId(), Reason.SELF_APPROVAL);
        assertThatThrownBy(() -> operations.recordCheckpoint(CORE, new OperationService.Checkpoint(1, new byte[32]))).isInstanceOf(Refusal.class);
    }

    private RoleBindingDeletion submitted() {
        RoleBindingDeletion o = Authority.operation(CLOCK);
        operations.submit(CORE, o.operationId(), o.canonicalBytes(), "", checkpoint());
        return o;
    }

    private RoleBindingDeletion confirmed() {
        RoleBindingDeletion o = submitted();
        operations.confirm(person(REQUESTER), o.operationId(), o.digest());
        return o;
    }

    private RoleBindingDeletion concluded() {
        RoleBindingDeletion o = confirmed();
        operations.approve(person(APPROVER), o.operationId(), o.digest());
        UUID grant = UUID.randomUUID();
        operations.claim(EXECUTOR, o.operationId(), grant);
        operations.report(EXECUTOR, o.operationId(), grant, AttemptOutcome.APPLIED);
        return o;
    }
}
