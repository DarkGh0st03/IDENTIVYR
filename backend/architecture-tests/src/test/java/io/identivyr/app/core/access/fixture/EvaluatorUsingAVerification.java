package io.identivyr.app.core.access.fixture;

import io.identivyr.remediation.RolePermissions.Answer;

/** Illegal on purpose: an evaluator that reads the cluster's own answer about an access (ADR-054). */
public final class EvaluatorUsingAVerification {

    public boolean allowed(Answer answer) {
        return answer == Answer.ALLOWED;
    }
}
