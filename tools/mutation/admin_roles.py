"""Deliberate faults in the roles of the administrative API (ADR-062), for mutate_module.py.

  IDV_LAB_PREBUILT_IMAGES=1 JAVA_HOME=JDK25 python3 tools/mutation/mutate_module.py apps/core-app tools/mutation/admin_roles.py
"""

S = "io.identivyr.app.core.security."
FAST = [S + "StepUpAuthorizationManagerTest", S + "AdminSessionLivenessTest"]
SLOW = ["io.identivyr.app.core.api.ApiRoutesIT", S + "AdminApiTokenValidationIT"]
ROLE, ROUTES, STEP, LIVE = "AdminRole.java", "AdminRoutes.java", "StepUpAuthorizationManager.java", "AdminSessionLiveness.java"

FAULTS = [
    ("an auditor with another role acts", ROLE, "return anyActs(roles) && !roles.contains(PLATFORM_AUDITOR);", "return anyActs(roles);", "killed"),
    ("the old role does not act any more", ROLE, "roles.contains(PLATFORM_OPERATOR) || roles.contains(PLATFORM_ADMIN)", "roles.contains(PLATFORM_OPERATOR)", "killed"),
    ("an operator does not act", ROLE, "roles.contains(PLATFORM_OPERATOR) || roles.contains(PLATFORM_ADMIN)", "roles.contains(PLATFORM_ADMIN)", "killed"),
    ("a viewer acts", ROLE, "roles.contains(PLATFORM_OPERATOR) || roles", "roles.contains(PLATFORM_OPERATOR) || roles.contains(PLATFORM_VIEWER) || roles", "killed"),
    ("a role in other letters is a role", ROLE, "role.token.equals(name)", "role.token.equalsIgnoreCase(name)", "killed"),
    ("an unknown role is a viewer", ROLE, "role -> role.token.equals(name)).findFirst()", "role -> role.token.equals(name)).findFirst().or(() -> Optional.of(PLATFORM_VIEWER))", "killed"),
    ("the auditor reads people", ROUTES, "READ(EnumSet.of(PLATFORM_VIEWER, PLATFORM_OPERATOR, PLATFORM_ADMIN))", "READ(EnumSet.allOf(AdminRole.class))", "killed"),
    ("the operator reads nothing", ROUTES, "READ(EnumSet.of(PLATFORM_VIEWER, PLATFORM_OPERATOR, PLATFORM_ADMIN))", "READ(EnumSet.of(PLATFORM_VIEWER, PLATFORM_ADMIN))", "killed"),
    ("the operator reads the ledger", ROUTES, "LEDGER(EnumSet.of(PLATFORM_AUDITOR, PLATFORM_ADMIN))", "LEDGER(EnumSet.of(PLATFORM_AUDITOR, PLATFORM_OPERATOR, PLATFORM_ADMIN))", "killed"),
    ("the old role loses the ledger", ROUTES, "LEDGER(EnumSet.of(PLATFORM_AUDITOR, PLATFORM_ADMIN))", "LEDGER(EnumSet.of(PLATFORM_AUDITOR))", "killed"),
    ("a viewer has no session", ROUTES, "SESSION(EnumSet.allOf(AdminRole.class))", "SESSION(EnumSet.of(PLATFORM_OPERATOR, PLATFORM_AUDITOR, PLATFORM_ADMIN))", "killed"),
    ("the ledger is read like the rest", ROUTES, "get(LedgerController.EVENTS_PATH, Need.LEDGER)", "get(LedgerController.EVENTS_PATH, Need.READ)", "killed"),
    ("the verification is read like the rest", ROUTES, "get(LedgerController.VERIFICATION_PATH, Need.LEDGER)", "get(LedgerController.VERIFICATION_PATH, Need.READ)", "killed"),
    ("a proposal is a reading", ROUTES, "post(RemediationController.PATH, Need.ACT)", "post(RemediationController.PATH, Need.READ)", "killed"),
    ("an abandonment is a reading", ROUTES, "post(ObservationRunAdministrationController.ABANDONMENT_PATH, Need.ACT)", "post(ObservationRunAdministrationController.ABANDONMENT_PATH, Need.READ)", "killed"),
    ("the history of a person is not listed", ROUTES, "            get(IdentityHistoryController.PATH, Need.READ),\n", "", "killed"),
    ("the history of a person is for the auditor", ROUTES, "get(IdentityHistoryController.PATH, Need.READ)", "get(IdentityHistoryController.PATH, Need.LEDGER)", "killed"),
    ("a question about access needs a role that acts", ROUTES, "post(AccessController.EVALUATIONS_PATH, Need.READ)", "post(AccessController.EVALUATIONS_PATH, Need.ACT)", "killed"),
    ("two roles that do not go together are not said", STEP, "            throw new RolesNotSeparatedException();", "            return new AuthorizationDecision(false);", "killed"),
    ("two roles that do not go together are let through", STEP, "if (!AdminRole.mayAct(roles)) {", "if (false) {", "killed"),
    ("no role that acts is needed", STEP, "if (!AdminRole.anyActs(roles)) {", "if (false) {", "killed"),
    ("the auditor added meanwhile is not seen", LIVE, "if (AdminRole.mayAct(roles)) {", "if (AdminRole.anyActs(roles)) {", "killed"),
    ("the role taken away meanwhile is not seen", LIVE, "if (AdminRole.mayAct(roles)) {", "if (true) {", "killed"),
    ("the auditor added meanwhile passes for a role taken away", LIVE, "return AdminRole.anyActs(roles) ? Result.ROLES_NOT_SEPARATED : Result.ROLE_NOT_GRANTED;", "return Result.ROLE_NOT_GRANTED;", "killed"),
    ("a role taken away passes for two that do not go together", LIVE, "return AdminRole.anyActs(roles) ? Result.ROLES_NOT_SEPARATED : Result.ROLE_NOT_GRANTED;", "return Result.ROLES_NOT_SEPARATED;", "killed"),
    ("two roles that do not go together by now are not said", STEP, "case ROLES_NOT_SEPARATED -> throw new RolesNotSeparatedException();", "case ROLES_NOT_SEPARATED -> new AuthorizationDecision(false);", "killed"),
    ("two roles that do not go together by now are let through", STEP, "case ROLES_NOT_SEPARATED -> throw new RolesNotSeparatedException();", "case ROLES_NOT_SEPARATED -> new AuthorizationDecision(true);", "killed"),
]
