package io.identivyr.app.core.security;

import static io.identivyr.app.core.security.AdminRole.PLATFORM_ADMIN;
import static io.identivyr.app.core.security.AdminRole.PLATFORM_AUDITOR;
import static io.identivyr.app.core.security.AdminRole.PLATFORM_OPERATOR;
import static io.identivyr.app.core.security.AdminRole.PLATFORM_VIEWER;

import io.identivyr.app.core.api.AccessController;
import io.identivyr.app.core.api.AdminSessionController;
import io.identivyr.app.core.api.CredentialsController;
import io.identivyr.app.core.api.GovernanceController;
import io.identivyr.app.core.api.IdentityController;
import io.identivyr.app.core.api.IdentityHistoryController;
import io.identivyr.app.core.api.LedgerController;
import io.identivyr.app.core.api.NeighbourController;
import io.identivyr.app.core.api.ObservationRunAdministrationController;
import io.identivyr.app.core.api.ObservedChangesController;
import io.identivyr.app.core.api.ProjectionController;
import io.identivyr.app.core.api.RemediationController;
import java.util.EnumSet;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;
import org.springframework.http.HttpMethod;

/**
 * Every route of the administrative API and who may use it (ADR-062). The authorization rules and the endpoints that a
 * refusal may name are made from this table only: a route that is not here is denied to everybody, and a test fails.
 * The one address that needs nobody is apart, in {@link SignInSecurityConfiguration}.
 */
public final class AdminRoutes {

    /** What a route asks for. */
    public enum Need {
        /** The caller's own session. */
        SESSION(EnumSet.allOf(AdminRole.class)),
        /** What was observed, derived and found: people are in it, so the auditor is not. */
        READ(EnumSet.of(PLATFORM_VIEWER, PLATFORM_OPERATOR, PLATFORM_ADMIN)),
        /** The ledger: what every person did here. */
        LEDGER(EnumSet.of(PLATFORM_AUDITOR, PLATFORM_ADMIN)),
        /** An administrative mutation. It also needs a recent second factor and no {@link AdminRole#PLATFORM_AUDITOR}. */
        ACT(EnumSet.of(PLATFORM_OPERATOR, PLATFORM_ADMIN));

        private final Set<AdminRole> roles;

        Need(Set<AdminRole> roles) {
            this.roles = roles;
        }

        public Set<AdminRole> roles() {
            return Set.copyOf(roles);
        }

        String[] authorities() {
            return roles.stream().map(AdminRole::authority).toArray(String[]::new);
        }
    }

    /** @param path the path as the controller declares it, with its variables */
    public record Route(HttpMethod method, String path, Need need) {
    }

    public static final List<Route> ALL = List.of(
            get(AdminSessionController.PATH, Need.SESSION),
            get(LedgerController.EVENTS_PATH, Need.LEDGER),
            get(LedgerController.VERIFICATION_PATH, Need.LEDGER),
            get(ProjectionController.SOURCES_PATH, Need.READ),
            get(ProjectionController.SOURCE_PATH, Need.READ),
            get(ProjectionController.OBJECTS_PATH, Need.READ),
            get(ProjectionController.RELATIONSHIPS_PATH, Need.READ),
            get(NeighbourController.PATH, Need.READ),
            get(IdentityController.SUMMARY_PATH, Need.READ),
            get(IdentityController.INVENTORY_PATH, Need.READ),
            get(IdentityController.PRINCIPAL_PATH, Need.READ),
            get(IdentityController.IDENTITY_PATH, Need.READ),
            get(IdentityHistoryController.PATH, Need.READ),
            get(GovernanceController.FINDINGS_PATH, Need.READ),
            get(GovernanceController.FINDING_PATH, Need.READ),
            get(GovernanceController.LATEST_EVALUATION_PATH, Need.READ),
            get(GovernanceController.EVALUATIONS_PATH, Need.READ),
            get(GovernanceController.EVALUATION_PATH, Need.READ),
            get(GovernanceController.ATTEMPTS_PATH, Need.READ),
            get(GovernanceController.NON_HUMAN_IDENTITIES_PATH, Need.READ),
            get(ObservedChangesController.PATH, Need.READ),
            get(CredentialsController.PATH, Need.READ),
            // The questions about access change nothing: they are a POST to stay out of the address (M2-11).
            get(AccessController.CAPABILITIES_PATH, Need.READ),
            post(AccessController.EVALUATIONS_PATH, Need.READ),
            post(AccessController.INVERSE_EVALUATIONS_PATH, Need.READ),
            post(AccessController.REACH_EVALUATIONS_PATH, Need.READ),
            post(AccessController.STEP_CHAINS_PATH, Need.READ),
            get(RemediationController.PATH, Need.READ),
            get(RemediationController.ONE_PATH, Need.READ),
            // M4-C, ADR-054: this proposes a remediation. Nothing here approves one.
            post(RemediationController.PATH, Need.ACT),
            // M1.4a, ADR-041.
            post(ObservationRunAdministrationController.ABANDONMENT_PATH, Need.ACT));

    private AdminRoutes() {
    }

    static Set<String> paths() {
        return ALL.stream().map(Route::path).collect(Collectors.toUnmodifiableSet());
    }

    private static Route get(String path, Need need) {
        return new Route(HttpMethod.GET, path, need);
    }

    private static Route post(String path, Need need) {
        return new Route(HttpMethod.POST, path, need);
    }
}
