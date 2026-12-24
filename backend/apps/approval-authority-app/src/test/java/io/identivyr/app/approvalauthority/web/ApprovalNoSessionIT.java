package io.identivyr.app.approvalauthority.web;

import static org.assertj.core.api.Assertions.assertThat;

import io.identivyr.app.approvalauthority.support.AuthorityRuntime;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpRequest.BodyPublishers;
import java.net.http.HttpResponse;
import java.net.http.HttpResponse.BodyHandlers;
import java.util.List;
import org.junit.jupiter.api.Test;

/**
 * A request to the approval pages that is not signed in must open no session. CSRF stays required, so a state-changing
 * request still fails; it just no longer costs a session. Otherwise anyone who can reach the authority opens 15-minute
 * sessions without a credential until the heap is gone. The legitimate flow and the CSRF checks are in
 * {@link ApprovalPagesIT}; here we watch only that nothing opens a session.
 */
class ApprovalNoSessionIT extends AuthorityRuntime {

    private static final String SESSION = "__Host-idv-approval";
    private final HttpClient http = HttpClient.newBuilder().followRedirects(HttpClient.Redirect.NEVER).build();

    private HttpResponse<String> send(String method, String path, String cookie) throws Exception {
        HttpRequest.Builder b = HttpRequest.newBuilder(URI.create(ORIGIN + path)).method(method, BodyPublishers.noBody());
        if (cookie != null) {
            b.header("Cookie", SESSION + "=" + cookie);
        }
        return http.send(b.build(), BodyHandlers.ofString());
    }

    private static boolean opensSession(HttpResponse<String> r) {
        return r.headers().allValues("set-cookie").stream().anyMatch(c -> c.startsWith(SESSION + "="));
    }

    @Test
    void noMethodOnTheApprovalPathsOpensASession() throws Exception {
        List<String> paths = List.of("/approval", "/approval/", "/approval/x", "/approval/callback",
                "/approval/callback?code=a&state=b", "/approval/halt", "/approval/resume", "/approval/sign-out", "/approval/style.css");
        for (String cookie : new String[] {null, "not-a-real-session-id"}) {
            for (String method : List.of("GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS")) {
                for (String path : paths) {
                    HttpResponse<String> r = send(method, path, cookie);
                    assertThat(opensSession(r)).as("%s %s (cookie %s) opened a session: %d", method, path, cookie, r.statusCode()).isFalse();
                }
            }
        }
    }

    @Test
    void aStateChangingRequestWithoutASessionIsStillRefused() throws Exception {
        for (String method : List.of("POST", "PUT", "DELETE", "PATCH")) {
            assertThat(send(method, "/approval/x", null).statusCode()).as("%s /approval/x", method).isEqualTo(403);
        }
    }
}
