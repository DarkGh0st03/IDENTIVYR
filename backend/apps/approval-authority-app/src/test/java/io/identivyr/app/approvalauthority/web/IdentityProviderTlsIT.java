package io.identivyr.app.approvalauthority.web;

import static io.identivyr.app.approvalauthority.support.Authority.APPROVER;
import static io.identivyr.app.approvalauthority.support.Authority.CORE;
import static io.identivyr.app.approvalauthority.support.Authority.REQUESTER;
import static io.identivyr.app.approvalauthority.support.Authority.checkpoint;
import static io.identivyr.app.approvalauthority.support.AuthorityRuntime.CLOCK;
import static io.identivyr.app.approvalauthority.support.AuthorityRuntime.DATABASE;
import static io.identivyr.app.approvalauthority.support.AuthorityRuntime.PKI;
import static org.assertj.core.api.Assertions.assertThat;

import io.identivyr.app.approvalauthority.ApprovalAuthorityApplication;
import io.identivyr.app.approvalauthority.operation.OperationService;
import io.identivyr.app.approvalauthority.support.Authority;
import io.identivyr.app.approvalauthority.support.AuthorityRuntime;
import io.identivyr.app.approvalauthority.support.Browser;
import io.identivyr.app.approvalauthority.support.LocalIdentityProvider;
import io.identivyr.approval.RoleBindingDeletion;
import io.identivyr.testsupport.TestPorts;
import io.identivyr.testsupport.TestServicePki.Store;
import io.identivyr.testsupport.TestServicePki.Usage;
import io.identivyr.testsupport.TestServicePki.Validity;
import java.io.IOException;
import java.net.http.HttpResponse;
import java.util.LinkedHashMap;
import java.util.Map;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

/** SR-014, ADR-064: the whole authority with an identity provider that speaks TLS, and with others that take its place. */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.DEFINED_PORT,
        classes = {ApprovalAuthorityApplication.class, AuthorityRuntime.TestClock.class})
@ExtendWith(OutputCaptureExtension.class)
class IdentityProviderTlsIT {

    private static final int PORT = TestPorts.reserve();
    private static final String HERE = "http://localhost:" + PORT;
    private static LocalIdentityProvider idp;

    @Autowired
    private OperationService operations;

    @DynamicPropertySource
    static void tls(DynamicPropertyRegistry registry) throws IOException {
        idp = new LocalIdentityProvider("identivyr-approval-authority", CLOCK, PKI.issue(null, Usage.SERVER));
        AuthorityRuntime.configure(registry, idp, PORT, TestPorts.reserve());
        registry.add("identivyr.identity-provider.plain-http", () -> "");
        registry.add("identivyr.identity-provider.ca-file", () -> PKI.caCertificate().toString());
    }

    @Test
    @DisplayName("In the place of Keycloak nobody lets anyone in or confirms a decision; halting and revoking still work")
    void certificates(CapturedOutput output) throws Exception {
        DATABASE.reset();
        CLOCK.reset();
        RoleBindingDeletion o = Authority.operation(CLOCK);
        operations.submit(CORE, o.operationId(), o.canonicalBytes(), "", checkpoint());
        String page = HERE + "/approval/operations/" + o.operationId();
        String path = "/approval/operations/" + o.operationId();

        Browser requester = Browser.ofSomeoneWhoIgnoresWarnings();
        idp.next(idp.login(REQUESTER, "rita", "remediation-requester"));
        assertThat(requester.press(requester.get(page), path + "/confirm").body()).contains("Pending approval");
        Browser approver = Browser.ofSomeoneWhoIgnoresWarnings();
        idp.next(idp.login(APPROVER, "ada", "remediation-approver"));
        assertThat(Browser.offers(approver.get(page), path + "/approve")).isTrue();

        Map<String, Store> wrong = new LinkedHashMap<>();
        wrong.put("its certificate has expired", PKI.issue(null, Usage.SERVER, Validity.EXPIRED, true));
        wrong.put("its certificate is not from the configured certificate authority", PKI.issue(null, Usage.SERVER, Validity.VALID, false));
        wrong.put("its certificate is for another name", PKI.issueForHost("keycloak.example"));
        int calls = idp.callsOfTheAuthority.get();
        for (var one : wrong.entrySet()) {
            idp.present(one.getValue());
            HttpResponse<String> refused = approver.press(approver.get(page), path + "/approve");
            assertThat(refused.statusCode()).as(one.getKey()).isEqualTo(503);
            HttpResponse<String> signIn = Browser.ofSomeoneWhoIgnoresWarnings().get(page);
            assertThat(signIn.statusCode()).as(one.getKey()).isEqualTo(401);
            assertThat(signIn.body()).contains("Sign-in failed");
            assertThat(output.getAll()).containsOnlyOnce("The identity provider is not trusted: " + one.getKey() + ". Nobody can sign in");
        }
        assertThat(idp.callsOfTheAuthority).as("neither the client's secret nor a token was sent").hasValue(calls);
        assertThat(requester.press(requester.get(HERE + "/approval"), "/approval/halt").body()).contains("Halted: no grant is issued.");

        idp.present(PKI.issue(null, Usage.SERVER));
        assertThat(approver.press(approver.get(HERE + "/approval"), "/approval/resume").body()).contains("Active.");
        assertThat(approver.press(approver.get(page), path + "/approve").body()).contains("State: Approved");
        idp.present(wrong.get("its certificate has expired"));
        assertThat(approver.press(approver.get(page), path + "/revoke").body()).contains("State: Revoked");
        assertThat(output.getAll()).doesNotContain(idp.clientSecret);
    }
}
