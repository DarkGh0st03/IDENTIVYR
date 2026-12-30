package io.identivyr.app.approvalauthority.web;

import io.identivyr.app.approvalauthority.operation.OperationService;
import io.identivyr.app.approvalauthority.operation.OperationView;
import io.identivyr.app.approvalauthority.operation.OperationView.DecisionKind;
import io.identivyr.app.approvalauthority.operation.OperationView.State;
import io.identivyr.app.approvalauthority.operation.Person;
import io.identivyr.app.approvalauthority.operation.Refusal;
import io.identivyr.app.approvalauthority.operation.Refusal.Reason;
import io.identivyr.app.approvalauthority.web.DecisionAuthorization.Role;
import io.identivyr.approval.RoleBindingDeletion;
import jakarta.servlet.http.HttpServletRequest;
import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.time.Clock;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import org.springframework.dao.DataAccessException;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClient;
import org.springframework.security.oauth2.client.web.OAuth2AuthorizedClientRepository;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.core.oidc.user.OidcUser;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.method.annotation.MethodArgumentTypeMismatchException;

/**
 * The authority's own pages (ADR-052 §2), without scripts. Whatever identifies the object of a decision is read from the
 * stored canonical document, whose digest is the one approved, signed and checked again by the executor. The core's
 * analysis is shown apart, and labelled as indicative.
 */
@RestController
class ApprovalPages {

    private final OperationService operations;
    private final DecisionAuthorization authorization;
    private final OAuth2AuthorizedClientRepository clients;
    private final WebProperties properties;
    private final Clock clock;
    private final byte[] style;

    ApprovalPages(OperationService operations, DecisionAuthorization authorization, OAuth2AuthorizedClientRepository clients,
            WebProperties properties, Clock clock) throws IOException {
        this.operations = operations;
        this.authorization = authorization;
        this.clients = clients;
        this.properties = properties;
        this.clock = clock;
        try (InputStream in = ApprovalPages.class.getResourceAsStream("/approval.css")) {
            this.style = in.readAllBytes();
        }
    }

    @GetMapping(path = WebSecurityConfiguration.STYLE, produces = "text/css")
    byte[] style() {
        return style;
    }

    @GetMapping(path = "/approval", produces = MediaType.TEXT_HTML_VALUE)
    String list(@AuthenticationPrincipal OidcUser user, CsrfToken csrf) {
        Instant now = clock.instant();
        Set<Role> roles = authorization.roles(user);
        boolean halted = operations.halted();
        Page page = Page.start("Operations");
        page.html("<p>Signed in as ").text(DecisionAuthorization.name(user)).html(".</p>");
        button(page, csrf, "/approval/sign-out", "Sign out", null);
        page.html("<h2>Grants</h2><p class=\"notice\">").html(halted ? "Halted: no grant is issued." : "Active.").html("</p>");
        if (!halted) {
            button(page, csrf, "/approval/halt", "Halt all grants", null);
        } else if (roles.contains(Role.APPROVER)) {
            button(page, csrf, "/approval/resume", "Resume grants", null);
        }
        OperationService.Overview overview = operations.overview();
        table(page, "Approved, or waiting for an approval", overview.active(), now);
        table(page, "Submitted by the core, confirmed by nobody", overview.drafts(), now);
        table(page, "Past operations, the last " + OperationService.LIST_LIMIT, overview.past(), now);
        page.html("<p><a href=\"" + LedgerPages.LEDGER + "\">What was recorded, in order</a></p>");
        return page.end();
    }

    private static void table(Page page, String title, List<OperationView> views, Instant now) {
        page.html("<h2>").html(title).html("</h2>");
        if (views.isEmpty()) {
            page.html("<p>None.</p>");
            return;
        }
        page.html("<table><thead><tr><th scope=\"col\">Role binding to delete</th>"
                + "<th scope=\"col\">State</th><th scope=\"col\">Submitted</th></tr></thead><tbody>");
        for (OperationView v : views) {
            page.html("<tr><td><a href=\"/approval/operations/").text(v.document().operationId()).html("\">")
                    .text(v.document().namespace() + "/" + v.document().name()).html("</a></td><td>").html(label(v.state(now)))
                    .html("</td><td>").text(v.submittedAt()).html("</td></tr>");
        }
        page.html("</tbody></table>");
    }

    @GetMapping(path = "/approval/operations/{id}", produces = MediaType.TEXT_HTML_VALUE)
    String operation(@PathVariable UUID id, @AuthenticationPrincipal OidcUser user, CsrfToken csrf) {
        OperationView v = operations.find(id).orElseThrow(() -> new Refusal(Reason.NOT_FOUND));
        RoleBindingDeletion o = v.document();
        State state = v.state(clock.instant());
        Page page = Page.start("Delete a Kubernetes RoleBinding");
        page.html("<p class=\"notice\">State: ").html(label(state)).html("</p>");
        if (state == State.AWAITING_REQUESTER) {
            page.html("<p>Nobody has confirmed this request yet. The requester below is only what the core declared.</p>");
        }
        page.html("<h2>What will be deleted</h2><table><tbody>")
                .row("Cluster", o.source() + " (" + o.clusterUid() + ")")
                .row("Namespace", o.namespace()).row("RoleBinding", o.name()).row("UID", o.uid())
                .row("Role it gives", o.roleKind().kubernetes() + " " + o.roleName())
                .row("To the ServiceAccount", o.serviceAccountNamespace() + "/" + o.serviceAccountName())
                .html("</tbody></table><h2>Request</h2><table><tbody>")
                .row("Operation", o.operationId()).row("Requester", o.requester()).row("Finding", o.finding())
                .row("Executor", o.executor()).row("Created", o.createdAt()).row("Expires", o.expiresAt())
                .row("SHA-256 of the document", v.digest()).html("</tbody></table>");
        if (!v.decisions().isEmpty()) {
            page.html("<h2>Decisions</h2><table><tbody>");
            v.decisions().forEach(d -> page.html("<tr><th scope=\"row\">").html(label(d.kind())).html("</th><td>")
                    .text(d.actorName() + " (" + d.actorId() + "), " + d.decidedAt()).html("</td></tr>"));
            if (v.approvalExpiresAt() != null) {
                page.row("Approval ends", v.approvalExpiresAt());
            }
            page.html("</tbody></table>");
        }
        if (!v.attempts().isEmpty()) {
            page.html("<h2>Attempts</h2><table><tbody>");
            v.attempts().forEach(a -> page.row("Attempt " + a.number(),
                    a.issuedAt() + ", " + a.outcome().map(Enum::name).orElse("no outcome reported yet")));
            page.html("</tbody></table>");
        }
        if (!v.impact().isEmpty()) {
            page.html("<h2>Analysis by the core (indicative)</h2><p>Written by the core and not verified here. "
                    + "Decide on the data above.</p><pre>").text(v.impact()).html("</pre>");
        }
        actions(page, v, state, user, csrf);
        return page.end();
    }

    private void actions(Page page, OperationView v, State state, OidcUser user, CsrfToken csrf) {
        Set<Role> roles = authorization.roles(user);
        boolean own = v.document().requester().equals(user.getSubject());
        String base = "/approval/operations/" + v.document().operationId();
        page.html("<h2>Your decision</h2>");
        if (state == State.AWAITING_REQUESTER && own && roles.contains(Role.REQUESTER)) {
            button(page, csrf, base + "/confirm", "Confirm my request", v.digest());
        }
        if ((state == State.AWAITING_REQUESTER || state == State.PENDING_APPROVAL) && own && roles.contains(Role.REQUESTER)) {
            button(page, csrf, base + "/withdraw", "Withdraw my request", v.digest());
        }
        if (state == State.PENDING_APPROVAL && roles.contains(Role.APPROVER)) {
            Optional<Reason> refusal = operations.cannotApprove(user.getSubject(), v);
            if (refusal.equals(Optional.of(Reason.SELF_APPROVAL))) {
                page.html("<p>You requested this operation: someone else has to approve it.</p>");
            } else if (refusal.isPresent()) {
                page.html("<p>You cannot approve this operation: ").html(refusal.get().text()).html(".</p>");
            } else {
                page.html("<p>This page shows exactly what will be deleted. It cannot prove that the binding is unauthorised: "
                        + "make sure of it, for example with the owner of the namespace, before you approve.</p>");
                button(page, csrf, base + "/approve", "Approve this deletion", v.digest());
            }
            button(page, csrf, base + "/reject", "Reject", v.digest());
        }
        if (v.stored() == State.APPROVED && (own || roles.contains(Role.APPROVER))) {
            button(page, csrf, base + "/revoke", "Revoke the approval", v.digest());
        }
        page.html("<p><a href=\"/approval\">All operations</a></p>");
    }

    @PostMapping("/approval/operations/{id}/{decision}")
    ResponseEntity<String> decide(@PathVariable UUID id, @PathVariable String decision, @RequestParam(required = false) String digest,
            @AuthenticationPrincipal OidcUser user, HttpServletRequest request) {
        try {
            switch (decision) {
                case "confirm" -> operations.confirm(confirmed(user, Role.REQUESTER, request), id, digest);
                case "withdraw" -> operations.withdraw(confirmed(user, Role.REQUESTER, request), id, digest);
                case "approve" -> operations.approve(confirmed(user, Role.APPROVER, request), id, digest);
                case "reject" -> operations.reject(confirmed(user, Role.APPROVER, request), id, digest);
                case "revoke" -> {
                    boolean own = operations.find(id).filter(v -> v.document().requester().equals(user.getSubject())).isPresent();
                    if (!own && !authorization.roles(user).contains(Role.APPROVER)) {
                        throw new Refusal(Reason.NOT_PERMITTED);
                    }
                    operations.revoke(authorization.withoutConfirmation(user), id, digest);
                }
                default -> throw new Refusal(Reason.NOT_FOUND);
            }
        } catch (Refusal e) {
            if (e.reason() == Reason.NOT_PERMITTED) {
                operations.recordDenied(user.getSubject(), id, e.reason());
            }
            throw e;
        }
        return seeOther("/approval/operations/" + id);
    }

    @PostMapping("/approval/halt")
    ResponseEntity<String> halt(@AuthenticationPrincipal OidcUser user) {
        operations.halt(authorization.withoutConfirmation(user), true);
        return seeOther("/approval");
    }

    /** Allowing grants again is a decision like an approval. */
    @PostMapping("/approval/resume")
    ResponseEntity<String> resume(@AuthenticationPrincipal OidcUser user, HttpServletRequest request) {
        operations.halt(confirmed(user, Role.APPROVER, request), false);
        return seeOther("/approval");
    }

    /** Ends this session, then goes to the identity provider to end its own. */
    @PostMapping(path = "/approval/sign-out", produces = MediaType.TEXT_HTML_VALUE)
    String signOut(@AuthenticationPrincipal OidcUser user, HttpServletRequest request) {
        request.getSession().invalidate();
        SecurityContextHolder.clearContext();
        return Page.goOn("Signed out", properties.endpoint("logout") + "?client_id=" + properties.clientId());
    }

    @ExceptionHandler
    ResponseEntity<String> refused(Refusal refusal, HttpServletRequest request) {
        HttpStatus status = switch (refusal.reason()) {
            case NOT_FOUND -> HttpStatus.NOT_FOUND;
            case NOT_PERMITTED, SELF_APPROVAL, UNDECLARED_ACCOUNT, NOT_THE_REQUESTER, REAUTHENTICATE -> HttpStatus.FORBIDDEN;
            case UNVERIFIABLE -> HttpStatus.SERVICE_UNAVAILABLE;
            default -> HttpStatus.CONFLICT;
        };
        Page page = Page.start("Not done").html("<p class=\"notice\">Nothing was changed: ").html(refusal.reason().text()).html(".</p>");
        if (refusal.reason() == Reason.REAUTHENTICATE) {
            String operation = request.getRequestURI().replaceFirst("/[a-z]+$", "");
            page.html("<p><a href=\"" + WebSecurityConfiguration.LOGIN + "?" + WebSecurityConfiguration.TO + "=").text(operation)
                    .html("\">Sign in again</a>, then repeat the decision.</p>");
        }
        return html(status, page.html("<p><a href=\"/approval\">All operations</a></p>").end());
    }

    @ExceptionHandler
    ResponseEntity<String> unavailable(DataAccessException e) {
        return html(HttpStatus.SERVICE_UNAVAILABLE, message("Not available", "The authority cannot work now. Nothing was changed."));
    }

    /** An address that names nothing, such as an identifier that is not one. */
    @ExceptionHandler
    ResponseEntity<String> notAnAddress(MethodArgumentTypeMismatchException e, HttpServletRequest request) {
        return refused(new Refusal(Reason.NOT_FOUND), request);
    }

    static String message(String title, String text) {
        return Page.start(title).html("<p class=\"notice\">").html(text).html("</p><p><a href=\"/approval\">All operations</a></p>").end();
    }

    private Person confirmed(OidcUser user, Role role, HttpServletRequest request) {
        OAuth2AuthorizedClient client = clients.loadAuthorizedClient(WebSecurityConfiguration.REGISTRATION,
                SecurityContextHolder.getContext().getAuthentication(), request);
        return authorization.confirm(user, Optional.ofNullable(client).map(OAuth2AuthorizedClient::getAccessToken).orElse(null), role);
    }

    private static void button(Page page, CsrfToken csrf, String action, String label, String digest) {
        page.html("<form method=\"post\" action=\"").text(action).html("\"><input type=\"hidden\" name=\"").text(csrf.getParameterName())
                .html("\" value=\"").text(csrf.getToken()).html("\">");
        if (digest != null) {
            page.html("<input type=\"hidden\" name=\"digest\" value=\"").text(digest).html("\">");
        }
        page.html("<button type=\"submit\">").html(label).html("</button></form>");
    }

    private static String label(Enum<?> value) {
        String words = value.name().toLowerCase(java.util.Locale.ROOT).replace('_', ' ');
        return Character.toUpperCase(words.charAt(0)) + words.substring(1);
    }

    private static ResponseEntity<String> seeOther(String location) {
        return ResponseEntity.status(HttpStatus.SEE_OTHER).location(URI.create(location)).build();
    }

    static ResponseEntity<String> html(HttpStatus status, String body) {
        return ResponseEntity.status(status).contentType(MediaType.parseMediaType("text/html;charset=UTF-8")).body(body);
    }
}
