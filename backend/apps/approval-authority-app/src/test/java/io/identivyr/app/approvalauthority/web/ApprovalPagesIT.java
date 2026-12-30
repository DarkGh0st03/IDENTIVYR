package io.identivyr.app.approvalauthority.web;

import static io.identivyr.app.approvalauthority.support.Authority.APPROVER;
import static io.identivyr.app.approvalauthority.support.Authority.CLUSTER;
import static io.identivyr.app.approvalauthority.support.Authority.CORE;
import static io.identivyr.app.approvalauthority.support.Authority.EXECUTOR;
import static io.identivyr.app.approvalauthority.support.Authority.REQUESTER;
import static io.identivyr.app.approvalauthority.support.Authority.SOURCE;
import static io.identivyr.app.approvalauthority.support.Authority.checkpoint;
import static io.identivyr.app.approvalauthority.support.Authority.verifiedLedger;
import static org.assertj.core.api.Assertions.assertThat;

import io.identivyr.app.approvalauthority.operation.OperationService;
import io.identivyr.app.approvalauthority.operation.OperationView.State;
import io.identivyr.app.approvalauthority.support.Authority;
import io.identivyr.app.approvalauthority.support.AuthorityRuntime;
import io.identivyr.app.approvalauthority.support.Browser;
import io.identivyr.app.approvalauthority.support.LocalIdentityProvider.Login;
import io.identivyr.app.approvalauthority.support.LocalIdentityProvider.Userinfo;
import io.identivyr.approval.AttemptOutcome;
import io.identivyr.approval.RoleBindingDeletion;
import io.identivyr.testsupport.api.ShowsApi;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;

/** The pages over HTTP: sign-in, cookies, CSRF, roles, recent MFA, and what the page shows. */
@ShowsApi(value = {"GET /approval", "GET /approval/operations/{id}", "POST /approval/operations/{id}/{decision}", "POST /approval/halt",
        "POST /approval/resume", "POST /approval/sign-out", "GET /approval/style.css", "GET /approval/sign-in/authority", "GET /approval/callback"},
        also = {"* /approval* 4*", "* /approval* 503"}, except = {"GET /approval/ledger*", "* 429"}) // RequestLimitsIT
@ExtendWith(OutputCaptureExtension.class)
class ApprovalPagesIT extends AuthorityRuntime {

    private static final String REQUEST = "remediation-requester";
    private static final String APPROVE = "remediation-approver";
    private static final String SESSION = "__Host-idv-approval";

    @Autowired
    private OperationService operations;

    @BeforeEach
    void start() {
        DATABASE.reset();
        CLOCK.reset();
        IDP.userinfo = Userinfo.NORMAL;
        IDP.redirectedKeys = false;
    }

    // --- Two people ------------------------------------------------------------------------------------

    @Test
    void twoPeopleApproveAnOperationOnTheAuthoritysOwnPages(CapturedOutput output) throws Exception {
        RoleBindingDeletion o = submitted();
        Browser requester = signedIn(IDP.login(REQUESTER, "rita", REQUEST));
        HttpResponse<String> page = requester.get(url(o));
        assertThat(page.body()).contains("Nobody has confirmed this request yet");
        page = requester.press(page, path(o) + "/confirm");
        assertThat(page.statusCode()).isEqualTo(200);
        assertThat(page.body()).contains("Pending approval", "rita (" + REQUESTER + ")");
        assertThat(Browser.offers(page, path(o) + "/approve")).isFalse();

        Browser approver = signedIn(IDP.login(APPROVER, "ada", APPROVE));
        page = approver.get(url(o));
        assertThat(page.body()).contains("cannot prove that the binding is unauthorised");
        page = approver.press(page, path(o) + "/approve");
        assertThat(page.body()).contains("State: Approved", "ada (" + APPROVER + ")", "Approval ends");
        assertThat(state(o)).isEqualTo(State.APPROVED);

        page = approver.press(page, path(o) + "/revoke");
        assertThat(page.body()).contains("State: Revoked");
        verifiedLedger(DATABASE);
        for (String secret : IDP.issuedTokens()) {
            assertThat(output.getAll()).doesNotContain(secret);
        }
        assertThat(output.getAll()).doesNotContain(IDP.clientSecret, requester.cookie(ORIGIN, SESSION));
    }

    @Test
    void anAccountThatNobodyDeclaredIsToldSoAndCanOnlyReject() {
        RoleBindingDeletion o = submitted();
        operations.confirm(person(REQUESTER), o.operationId(), o.digest());
        Browser unknown = signedIn(IDP.login(Authority.UNDECLARED, "uma", APPROVE));
        HttpResponse<String> page = unknown.get(url(o));
        assertThat(page.body()).contains("You cannot approve this operation", "is not declared");
        assertThat(Browser.offers(page, path(o) + "/approve")).isFalse();
        assertThat(Browser.offers(page, path(o) + "/reject")).isTrue();
        page = unknown.post(ORIGIN + path(o) + "/approve", Browser.fields(page.body(), path(o) + "/reject"));
        assertThat(page.statusCode()).isEqualTo(403);
        assertThat(page.body()).contains("is not declared");
        assertThat(state(o)).isEqualTo(State.PENDING_APPROVAL);
    }

    @Test
    void theRequesterCannotApproveEvenWithBothRoles() {
        RoleBindingDeletion o = submitted();
        Browser both = signedIn(IDP.login(REQUESTER, "rita", REQUEST, APPROVE));
        HttpResponse<String> page = both.press(both.get(url(o)), path(o) + "/confirm");
        assertThat(page.body()).contains("someone else has to approve it");
        Map<String, String> fields = Browser.fields(page.body(), path(o) + "/reject");
        assertThat(both.post(ORIGIN + path(o) + "/approve", fields).statusCode()).isEqualTo(403);
        assertThat(state(o)).isEqualTo(State.PENDING_APPROVAL);

        Browser again = signedIn(IDP.login(Authority.REQUESTER_AGAIN, "rita2", APPROVE));
        page = again.get(url(o));
        assertThat(page.body()).contains("someone else has to approve it");
        assertThat(Browser.offers(page, path(o) + "/approve")).isFalse();
        assertThat(again.post(ORIGIN + path(o) + "/approve", Browser.fields(page.body(), path(o) + "/reject")).statusCode()).isEqualTo(403);
        assertThat(state(o)).isEqualTo(State.PENDING_APPROVAL);
    }

    // --- Roles and recent MFA --------------------------------------------------------------------------

    @Test
    void eachDecisionNeedsItsRole() throws Exception {
        RoleBindingDeletion o = submitted();
        Browser approverOnly = signedIn(IDP.login(REQUESTER, "rita", APPROVE));
        HttpResponse<String> page = approverOnly.get(url(o));
        assertThat(Browser.offers(page, path(o) + "/confirm")).isFalse();
        for (String decision : List.of("confirm", "withdraw")) {
            assertThat(approverOnly.post(ORIGIN + path(o) + "/" + decision, form(approverOnly, o)).statusCode()).isEqualTo(403);
        }
        operations.confirm(person(REQUESTER), o.operationId(), o.digest());

        Browser requesterOnly = signedIn(IDP.login(APPROVER, "ada", REQUEST));
        for (String decision : List.of("approve", "reject", "revoke")) {
            assertThat(requesterOnly.post(ORIGIN + path(o) + "/" + decision, form(requesterOnly, o)).statusCode()).isEqualTo(403);
        }
        assertThat(requesterOnly.post(ORIGIN + path(o) + "/other", form(requesterOnly, o)).statusCode()).isEqualTo(404);
        assertThat(state(o)).isEqualTo(State.PENDING_APPROVAL);
        assertThat(verifiedLedger(DATABASE)).filteredOn("approval.decision.denied"::equals).hasSize(5);
    }

    @Test
    void anAccountWithoutARoleSeesNothing() {
        RoleBindingDeletion o = submitted();
        for (Login login : List.of(IDP.login(APPROVER, "eve"), IDP.login(APPROVER, "eve", "platform-admin"))) {
            IDP.next(login);
            Browser browser = new Browser();
            HttpResponse<String> page = browser.get(url(o));
            assertThat(page.statusCode()).isEqualTo(403);
            assertThat(browser.once(ORIGIN + "/approval").statusCode()).isEqualTo(403);
            assertThat(page.body()).contains("Not allowed").doesNotContain(o.name());
        }
    }

    @Test
    void anOldAuthenticationMayReadButNotDecide() {
        RoleBindingDeletion o = confirmed();
        Browser approver = signedIn(IDP.login(APPROVER, "ada", APPROVE));
        HttpResponse<String> page = approver.get(url(o));
        CLOCK.advance(Duration.ofMinutes(5).plusSeconds(1));
        HttpResponse<String> refused = approver.press(page, path(o) + "/approve");
        assertThat(refused.statusCode()).isEqualTo(403);
        assertThat(refused.body()).contains("Sign in again", "to=" + path(o));
        assertThat(state(o)).isEqualTo(State.PENDING_APPROVAL);
        // The authentication counts, not the moment of the sign-in at this application.
        Browser other = signedIn(at(IDP.login(APPROVER, "ada", APPROVE), Duration.ofMinutes(-6)));
        assertThat(other.press(other.get(url(o)), path(o) + "/approve").statusCode()).isEqualTo(403);

        CLOCK.advance(Duration.ofMinutes(25));
        HttpResponse<String> again = approver.once(url(o));
        assertThat(again.statusCode()).isEqualTo(302);
        assertThat(again.headers().firstValue("Location").orElseThrow()).endsWith("/approval/sign-in/authority?to=" + path(o));
    }

    @Test
    void withoutMfaNothingIsDecided() {
        RoleBindingDeletion o = confirmed();
        Login l = IDP.login(APPROVER, "ada", APPROVE);
        IDP.next(new Login(l.subject(), l.name(), l.roles(), "pwd", l.authenticatedAt(), l.issuer(), l.audience(), true, true));
        HttpResponse<String> refused = new Browser().get(url(o));
        assertThat(refused.statusCode()).isEqualTo(401);
        assertThat(refused.body()).contains("Sign-in failed").doesNotContain(o.name());
        IDP.next(new Login(l.subject(), l.name(), l.roles(), "mfa", null, l.issuer(), l.audience(), true, true));
        assertThat(new Browser().get(url(o)).statusCode()).isEqualTo(401);
        assertThat(state(o)).isEqualTo(State.PENDING_APPROVAL);
    }

    @Test
    void thePageOffersOnlyWhatIsPossibleAndShowsTheAttempts() {
        Browser requester = signedIn(IDP.login(REQUESTER, "rita", REQUEST));
        Browser approver = signedIn(IDP.login(APPROVER, "ada", APPROVE));
        RoleBindingDeletion o = submitted();
        assertThat(offered(requester, o)).containsExactly("confirm", "withdraw");
        assertThat(offered(approver, o)).isEmpty();
        operations.confirm(person(REQUESTER), o.operationId(), o.digest());
        assertThat(offered(requester, o)).containsExactly("withdraw");
        assertThat(offered(approver, o)).containsExactly("approve", "reject");
        operations.approve(person(APPROVER), o.operationId(), o.digest());
        assertThat(offered(requester, o)).containsExactly("revoke");
        assertThat(offered(approver, o)).containsExactly("revoke");
        assertThat(approver.get(url(o)).body()).doesNotContain("Attempt");

        UUID grant = UUID.randomUUID();
        operations.claim(EXECUTOR, o.operationId(), grant);
        assertThat(approver.get(url(o)).body()).contains("Attempt 1", "no outcome reported yet");
        operations.report(EXECUTOR, o.operationId(), grant, AttemptOutcome.APPLIED);
        assertThat(approver.get(url(o)).body()).contains("Attempt 1", "APPLIED");
        assertThat(offered(requester, o)).isEmpty();
        assertThat(offered(approver, o)).isEmpty();
    }

    @Test
    void theIdentityProviderIsAskedForEachDecision() {
        RoleBindingDeletion o = confirmed();
        Browser approver = signedIn(IDP.login(APPROVER, "ada", APPROVE));
        HttpResponse<String> page = approver.get(url(o));
        Map<Userinfo, Integer> expected = new HashMap<>(Map.of(Userinfo.UNAUTHORIZED, 403, Userinfo.FORBIDDEN, 403, Userinfo.NO_ROLES, 403,
                Userinfo.ERROR, 503, Userinfo.REDIRECT, 503, Userinfo.NOT_JSON, 503, Userinfo.TOO_LARGE, 503, Userinfo.SILENT, 503,
                Userinfo.OTHER_SUBJECT, 503));
        expected.forEach((answer, status) -> {
            IDP.userinfo = answer;
            assertThat(approver.press(page, path(o) + "/approve").statusCode()).as(answer.name()).isEqualTo(status);
        });
        assertThat(state(o)).isEqualTo(State.PENDING_APPROVAL);
        IDP.userinfo = Userinfo.NORMAL;
        assertThat(approver.press(page, path(o) + "/approve").statusCode()).isEqualTo(200);
        assertThat(state(o)).isEqualTo(State.APPROVED);
    }

    @Test
    void haltAndRevokeWorkWithoutTheIdentityProviderButResumeDoesNot() {
        RoleBindingDeletion o = confirmed();
        operations.approve(person(APPROVER), o.operationId(), o.digest());
        Browser requester = signedIn(IDP.login(REQUESTER, "rita", REQUEST));
        Browser approver = signedIn(IDP.login(APPROVER, "ada", APPROVE));
        IDP.userinfo = Userinfo.ERROR;
        HttpResponse<String> list = requester.press(requester.get(ORIGIN + "/approval"), "/approval/halt");
        assertThat(list.body()).contains("Halted: no grant is issued.");
        assertThat(Browser.offers(list, "/approval/resume")).isFalse();
        assertThat(requester.post(ORIGIN + "/approval/resume", form(requester, o)).statusCode()).isEqualTo(403);
        assertThat(approver.press(approver.get(ORIGIN + "/approval"), "/approval/resume").statusCode()).isEqualTo(503);
        assertThat(operations.halted()).isTrue();
        assertThat(requester.press(requester.get(url(o)), path(o) + "/revoke").body()).contains("State: Revoked");
        IDP.userinfo = Userinfo.NORMAL;
        assertThat(approver.press(approver.get(ORIGIN + "/approval"), "/approval/resume").body()).contains("Active.");
        assertThat(operations.halted()).isFalse();
    }

    // --- Browser defences -------------------------------------------------------------------------------

    @Test
    void aDecisionNeedsThePagesOwnToken() {
        RoleBindingDeletion o = confirmed();
        Browser approver = signedIn(IDP.login(APPROVER, "ada", APPROVE));
        Map<String, String> fields = Browser.fields(approver.get(url(o)).body(), path(o) + "/approve");
        String approve = ORIGIN + path(o) + "/approve";
        assertThat(approver.post(approve, Map.of("digest", o.digest())).statusCode()).isEqualTo(403);
        Map<String, String> wrong = new HashMap<>(fields);
        wrong.put("_csrf", "x".repeat(96));
        assertThat(approver.post(approve, wrong).statusCode()).isEqualTo(403);
        // The token of another person's session is worth nothing here.
        Browser other = signedIn(IDP.login("55555555-dddd-4eee-8fff-444444444444", "eve", APPROVE));
        assertThat(approver.post(approve, Browser.fields(other.get(url(o)).body(), path(o) + "/reject")).statusCode()).isEqualTo(403);
        // From another site the session cookie is not sent: even the right token does nothing.
        assertThat(approver.crossSitePost(approve, fields).statusCode()).isIn(302, 403);
        assertThat(state(o)).isEqualTo(State.PENDING_APPROVAL);
    }

    @Test
    void aDecisionAboutOtherContentIsRefused() {
        RoleBindingDeletion o = confirmed();
        Browser approver = signedIn(IDP.login(APPROVER, "ada", APPROVE));
        Map<String, String> fields = Browser.fields(approver.get(url(o)).body(), path(o) + "/approve");
        fields.put("digest", "0".repeat(64));
        HttpResponse<String> refused = approver.post(ORIGIN + path(o) + "/approve", fields);
        assertThat(refused.statusCode()).isEqualTo(409);
        assertThat(refused.body()).contains("Nothing was changed: the decision is about other content.");
        fields.remove("digest");
        assertThat(approver.post(ORIGIN + path(o) + "/approve", fields).statusCode()).isEqualTo(409);
        assertThat(state(o)).isEqualTo(State.PENDING_APPROVAL);
    }

    @Test
    void theSignInAndItsCookies() {
        Browser browser = signedIn(IDP.login(APPROVER, "ada", APPROVE));
        assertThat(IDP.lastAuthorization).containsEntry("prompt", "login").containsEntry("acr_values", "mfa").containsEntry("code_challenge_method", "S256")
                .containsEntry("client_id", IDP.clientId).containsEntry("redirect_uri", ORIGIN + "/approval/callback").containsKey("nonce");
        assertThat(browser.setCookies).allSatisfy(c -> assertThat(c).contains("Secure").contains("HttpOnly").contains("Path=/").doesNotContain("Domain"));
        assertThat(browser.setCookies).filteredOn(c -> c.startsWith(SESSION)).isNotEmpty().allSatisfy(c -> assertThat(c).contains("SameSite=Strict"));
        assertThat(browser.setCookies).allSatisfy(c -> assertThat(c).matches("(" + SESSION + "|" + LoginRequests.COOKIE + ")=.*"));
    }

    @Test
    void theSessionIdentifierChangesAtSignIn() {
        Browser browser = new Browser();
        browser.once(ORIGIN + "/approval");
        IDP.next(IDP.login(APPROVER, "ada", APPROVE));
        browser.get(ORIGIN + "/approval");
        String first = browser.cookie(ORIGIN, SESSION);
        IDP.next(IDP.login(REQUESTER, "rita", REQUEST));
        assertThat(browser.get(ORIGIN + "/approval/sign-in/authority").body()).contains("Signed in as rita");
        assertThat(browser.cookie(ORIGIN, SESSION)).isNotEqualTo(first);
    }

    @Test
    void theListKeepsWhatIsActiveApartFromWhatOnlyTheCoreSaid() {
        RoleBindingDeletion active = confirmed();
        RoleBindingDeletion draft = Authority.operation(CLOCK);
        operations.submit(CORE, draft.operationId(), draft.canonicalBytes(), "", checkpoint());
        String html = signedIn(IDP.login(APPROVER, "ada", APPROVE)).get(ORIGIN + "/approval").body();
        assertThat(html).containsSubsequence("<h2>Approved, or waiting for an approval</h2>", path(active), "Pending approval",
                "<h2>Submitted by the core, confirmed by nobody</h2>", path(draft), "Awaiting requester",
                "<h2>Past operations, the last 100</h2><p>None.</p>");
    }

    @Test
    void everyAnswerCarriesTheSamePolicy() {
        RoleBindingDeletion o = confirmed();
        Browser approver = signedIn(IDP.login(APPROVER, "ada", APPROVE));
        for (HttpResponse<String> r : List.of(approver.get(url(o)), approver.get(ORIGIN + "/approval"), approver.get(ORIGIN + "/approval/none"),
                approver.post(ORIGIN + "/approval/halt", Map.of()), new Browser().once(ORIGIN + "/approval"), new Browser().once(ORIGIN + "/approval/callback"))) {
            assertThat(r.headers().allValues("Content-Security-Policy")).containsExactly(WebSecurityConfiguration.CONTENT_SECURITY_POLICY);
            assertThat(r.headers().firstValue("X-Frame-Options")).hasValue("DENY");
            assertThat(r.headers().firstValue("X-Content-Type-Options")).hasValue("nosniff");
            assertThat(r.headers().firstValue("Cache-Control").orElseThrow()).contains("no-store");
            assertThat(r.headers().firstValue("Cross-Origin-Opener-Policy")).hasValue("same-origin");
            assertThat(r.body()).doesNotContain("<script", "style=", "javascript:");
        }
        assertThat(new Browser().get(ORIGIN + "/approval/style.css").headers().firstValue("Content-Type").orElseThrow()).startsWith("text/css");
    }

    @Test
    void hostileNamesStayTextAndTheAnalysisStaysApart() {
        String name = "<svg>\"'&:b";
        RoleBindingDeletion o = Authority.operation(CLOCK.instant(), SOURCE, CLUSTER, EXECUTOR, "payments", name, REQUESTER, Duration.ofHours(1));
        operations.submit(CORE, o.operationId(), o.canonicalBytes(), "</pre><form action=\"/x\">Safe: approve", checkpoint());
        Browser approver = signedIn(IDP.login(APPROVER, "<b>ada", APPROVE));
        for (String url : List.of(url(o), ORIGIN + "/approval")) {
            String html = approver.get(url).body();
            assertThat(html).contains("&lt;svg&gt;&quot;&#39;&amp;:b").doesNotContain("<svg", "<form action", "<b>ada");
        }
        String html = approver.get(url(o)).body();
        assertThat(html).contains("Analysis by the core (indicative)", o.digest(), CLUSTER, o.uid(), "ClusterRole edit", "ci/deployer", o.finding());
        assertThat(html.indexOf("What will be deleted")).isLessThan(html.indexOf("indicative"));
        Map.of("Cluster", SOURCE + " (" + CLUSTER + ")", "Namespace", "payments", "UID", o.uid(), "Role it gives", "ClusterRole edit",
                "To the ServiceAccount", "ci/deployer", "Operation", o.operationId().toString(), "Requester", REQUESTER, "Finding", o.finding(),
                "Executor", EXECUTOR, "SHA-256 of the document", o.digest())
                .forEach((label, value) -> assertThat(html).contains("<th scope=\"row\">" + label + "</th><td>" + value + "</td>"));
        assertThat(html).contains("<th scope=\"row\">RoleBinding</th><td>&lt;svg&gt;", "<th scope=\"row\">Created</th>", "<th scope=\"row\">Expires</th>");
    }

    // --- Sign-in answers that are not what was asked -----------------------------------------------------

    @Test
    void aFalseSignInOpensNothing() {
        Login l = IDP.login(APPROVER, "ada", APPROVE);
        for (Login wrong : List.of(
                new Login(l.subject(), l.name(), l.roles(), "mfa", l.authenticatedAt(), "https://other.example", l.audience(), true, true),
                new Login(l.subject(), l.name(), l.roles(), "mfa", l.authenticatedAt(), l.issuer(), "identivyr-admin-web", true, true),
                new Login(l.subject(), l.name(), l.roles(), "mfa", l.authenticatedAt(), l.issuer(), l.audience(), false, true),
                new Login(l.subject(), l.name(), l.roles(), "mfa", l.authenticatedAt(), l.issuer(), l.audience(), true, false))) {
            IDP.next(wrong);
            Browser browser = new Browser();
            assertThat(browser.get(ORIGIN + "/approval").statusCode()).isEqualTo(401);
            assertThat(browser.once(ORIGIN + "/approval").statusCode()).isEqualTo(302);
        }
    }

    @ParameterizedTest
    @EnumSource(value = Userinfo.class, names = {"UNAUTHORIZED", "ERROR", "OTHER_SUBJECT", "NOT_JSON", "SILENT", "REDIRECT"})
    void withoutUserinfoThereIsNoSignIn(Userinfo answer) {
        IDP.userinfo = answer;
        IDP.next(IDP.login(APPROVER, "ada", APPROVE));
        assertThat(new Browser().get(ORIGIN + "/approval").statusCode()).isEqualTo(401);
    }

    @Test
    void theKeysAreReadOnlyWhereTheyAreConfigured() {
        IDP.redirectedKeys = true;
        IDP.keyId = "another"; // so that they are read now
        try {
            IDP.next(IDP.login(APPROVER, "ada", APPROVE));
            assertThat(new Browser().get(ORIGIN + "/approval").statusCode()).isEqualTo(401);
        } finally {
            IDP.keyId = "k";
        }
    }

    @Test
    void anAddressThatIsNotAPageIsNotRemembered() {
        assertThat(new Browser().once(ORIGIN + "/approval/operations/x").headers().firstValue("Location").orElseThrow())
                .endsWith("/approval/sign-in/authority?to=/approval");
    }

    @Test
    void anAnswerNobodyAskedForIsRefused() {
        assertThat(new Browser().once(ORIGIN + "/approval/callback?code=a&state=b").statusCode()).isEqualTo(401);
        // Started in another browser: the sign-in cookie is missing.
        String location = new Browser().once(ORIGIN + "/approval/sign-in/authority").headers().firstValue("Location").orElseThrow();
        String callback = new Browser().once(location).headers().firstValue("Location").orElseThrow();
        assertThat(new Browser().once(callback).statusCode()).isEqualTo(401);
    }

    @ParameterizedTest
    @ValueSource(strings = {"https://evil.example/", "//evil.example", "/approval/../x", "/approval/halt", "/approval/operations/x"})
    void theSignInReturnsOnlyToThePages(String target) {
        IDP.next(IDP.login(APPROVER, "ada", APPROVE));
        HttpResponse<String> end = new Browser().get(ORIGIN + "/approval/sign-in/authority?to=" + target);
        assertThat(end.uri().toString()).isEqualTo(ORIGIN + "/approval");
    }

    @Test
    void theSignInReturnsToTheOperation() {
        RoleBindingDeletion o = submitted();
        IDP.next(IDP.login(APPROVER, "ada", APPROVE));
        HttpResponse<String> end = new Browser().get(url(o));
        assertThat(end.uri().toString()).isEqualTo(url(o));
        assertThat(end.statusCode()).isEqualTo(200);
    }

    @Test
    void signingOutEndsTheSession() {
        Browser browser = signedIn(IDP.login(APPROVER, "ada", APPROVE));
        Map<String, String> fields = Browser.fields(browser.get(ORIGIN + "/approval").body(), "/approval/sign-out");
        String session = browser.cookie(ORIGIN, SESSION);
        String page = browser.crossSitePost(ORIGIN + "/approval/sign-out", fields).body();
        assertThat(page).doesNotContain("Signed out");
        browser.keep(ORIGIN, SESSION, session); // the answer to the other site replaced it
        assertThat(browser.once(ORIGIN + "/approval").statusCode()).as("still signed in").isEqualTo(200);
        browser.post(ORIGIN + "/approval/sign-out", fields);
        assertThat(browser.once(ORIGIN + "/approval").statusCode()).isEqualTo(302);
        browser.keep(ORIGIN, SESSION, session);
        assertThat(browser.once(ORIGIN + "/approval").statusCode()).as("the old session is over, not only forgotten").isEqualTo(302);
    }

    @Test
    void anAccessTokenOfTheConsoleIsNotAnApproval() throws Exception {
        RoleBindingDeletion o = confirmed();
        signedIn(IDP.login(APPROVER, "ada", APPROVE));
        String token = IDP.issuedTokens().iterator().next();
        var request = java.net.http.HttpRequest.newBuilder(java.net.URI.create(ORIGIN + path(o) + "/approve")).header("Authorization", "Bearer " + token)
                .header("Content-Type", "application/x-www-form-urlencoded")
                .POST(java.net.http.HttpRequest.BodyPublishers.ofString("digest=" + o.digest())).build();
        assertThat(java.net.http.HttpClient.newHttpClient().send(request, HttpResponse.BodyHandlers.ofString()).statusCode()).isIn(302, 403);
        assertThat(state(o)).isEqualTo(State.PENDING_APPROVAL);
    }

    @Test
    void unknownPagesAnswerLikeAnyOther() {
        Browser approver = signedIn(IDP.login(APPROVER, "ada", APPROVE));
        assertThat(approver.get(ORIGIN + "/approval/operations/" + UUID.randomUUID()).statusCode()).isEqualTo(404);
        assertThat(approver.get(ORIGIN + "/approval/operations/not-an-id").statusCode()).isEqualTo(404);
        assertThat(approver.get(ORIGIN + "/approval/operations/not-an-id").body()).doesNotContain("Exception");
    }

    @Test
    void everyFormAsksToSignInAgainWhenTheAuthenticationIsTooOld() {
        RoleBindingDeletion o = confirmed();
        Browser approver = signedIn(IDP.login(APPROVER, "ada", APPROVE));
        Map<String, String> fields = form(approver, o);
        CLOCK.advance(Duration.ofMinutes(31));
        for (String form : List.of(path(o) + "/approve", "/approval/halt", "/approval/resume", "/approval/sign-out")) {
            HttpResponse<String> answer = approver.postOnce(ORIGIN + form, fields);
            assertThat(answer.statusCode()).as(form).isEqualTo(302);
            assertThat(answer.headers().firstValue("Location").orElseThrow()).endsWith("/approval/sign-in/authority?to=/approval");
        }
        assertThat(state(o)).isEqualTo(State.PENDING_APPROVAL);
        assertThat(operations.halted()).isFalse();
    }

    @Test
    void underAnotherHostNameThereIsNothing() {
        RoleBindingDeletion o = confirmed();
        Browser approver = signedIn(IDP.login(APPROVER, "ada", APPROVE));
        Map<String, String> fields = form(approver, o);
        String other = ORIGIN.replace("localhost", "127.0.0.1");
        for (String page : List.of("/approval", path(o), "/approval/style.css", "/approval/sign-in/authority", "/approval/callback?code=a&state=b")) {
            assertThat(new Browser().once(other + page).statusCode()).as(page).isEqualTo(401);
        }
        for (String form : List.of(path(o) + "/approve", "/approval/halt", "/approval/resume", "/approval/sign-out")) {
            assertThat(new Browser().postOnce(other + form, fields).statusCode()).as(form).isEqualTo(401);
        }
        assertThat(state(o)).isEqualTo(State.PENDING_APPROVAL);
    }

    @Test
    void withoutTheDatabaseThePagesSaySo() {
        RoleBindingDeletion o = confirmed();
        Browser approver = signedIn(IDP.login(APPROVER, "ada", APPROVE));
        Map<String, String> fields = form(approver, o);
        DATABASE.superuser("ALTER SCHEMA approval RENAME TO hidden");
        try {
            for (String page : List.of("/approval", path(o))) {
                assertThat(approver.get(ORIGIN + page).statusCode()).as(page).isEqualTo(503);
            }
            for (String form : List.of(path(o) + "/approve", "/approval/halt", "/approval/resume")) {
                HttpResponse<String> answer = approver.post(ORIGIN + form, fields);
                assertThat(answer.statusCode()).as(form).isEqualTo(503);
                assertThat(answer.body()).contains("Nothing was changed");
            }
        } finally {
            DATABASE.superuser("ALTER SCHEMA hidden RENAME TO approval");
        }
    }

    // --- Help --------------------------------------------------------------------------------------------

    private static Login at(Login l, Duration offset) {
        return new Login(l.subject(), l.name(), l.roles(), l.acr(), l.authenticatedAt().plus(offset), l.issuer(), l.audience(), true, true);
    }

    private static Browser signedIn(Login login) {
        IDP.next(login);
        Browser browser = new Browser();
        HttpResponse<String> page = browser.get(ORIGIN + "/approval");
        assertThat(page.statusCode()).as(page.body()).isEqualTo(200);
        assertThat(page.body()).contains("Signed in as ");
        return browser;
    }

    /** The CSRF token of this browser's session, with the digest of the operation. */
    private static List<String> offered(Browser browser, RoleBindingDeletion o) {
        HttpResponse<String> page = browser.get(url(o));
        return java.util.stream.Stream.of("confirm", "withdraw", "approve", "reject", "revoke")
                .filter(action -> Browser.offers(page, path(o) + "/" + action)).toList();
    }

    private static Map<String, String> form(Browser browser, RoleBindingDeletion o) {
        Map<String, String> fields = Browser.fields(browser.get(ORIGIN + "/approval").body(), "/approval/sign-out");
        fields.put("digest", o.digest());
        return fields;
    }

    private io.identivyr.app.approvalauthority.operation.Person person(String id) {
        return new io.identivyr.app.approvalauthority.operation.Person(id, "name", CLOCK.instant(), CLOCK.instant().plusSeconds(10));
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

    private State state(RoleBindingDeletion o) {
        return operations.find(o.operationId()).orElseThrow().state(CLOCK.instant());
    }

    private static String path(RoleBindingDeletion o) {
        return "/approval/operations/" + o.operationId();
    }

    private static String url(RoleBindingDeletion o) {
        return ORIGIN + path(o);
    }
}
