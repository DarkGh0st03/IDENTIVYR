package io.identivyr.governance;

import io.identivyr.access.EntityRef;
import io.identivyr.access.Reason;
import io.identivyr.governance.CredentialFacts.Credential;
import io.identivyr.governance.CredentialFacts.Expiry;
import io.identivyr.governance.CredentialFacts.Kind;
import io.identivyr.governance.Declarations.CredentialPolicy;
import io.identivyr.governance.Finding.CredentialOutOfPolicy;
import io.identivyr.governance.Finding.CredentialOutOfPolicy.Axis;
import io.identivyr.governance.Finding.CredentialOutOfPolicy.State;
import io.identivyr.governance.Finding.Evidence;
import io.identivyr.governance.GovernanceRules.Case;
import java.time.Duration;
import java.time.Instant;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.SortedMap;
import java.util.TreeMap;

/**
 * G10: a credential or account that is expired but still enabled, or does not meet a declared policy. One finding per axis
 * (account expiry, password expiry, password age), so a key has one outcome. Only observed facts (ADR-051 point 1): this
 * reads the {@link CredentialFacts} that core-app translated from the credentials-report readers, never a system. Judges
 * only the source and type pairs that a policy names, and only a reading that is {@link Observed#present() current}.
 *
 * <p>No date reaches a finding: the condition and the evidence carry the state and the violated policy only, because the
 * history that keeps a finding keeps them and cannot be cleaned. Whoever needs the date reads credentials-report.
 */
final class CredentialRules {

    private static final EntityRef ACCOUNT_EXPIRY = axis(Axis.ACCOUNT_EXPIRY);
    private static final EntityRef PASSWORD_EXPIRY = axis(Axis.PASSWORD_EXPIRY);
    private static final EntityRef PASSWORD_AGE = axis(Axis.PASSWORD_AGE);
    /** The axis of what a reader could not read: its not-evaluable is grouped and counted by G05, never read as compliance. */
    private static final EntityRef COVERAGE = new EntityRef("governance", "credential-axis", "coverage");

    private final GovernanceRules rules;

    CredentialRules(GovernanceRules rules) {
        this.rules = rules;
    }

    private static EntityRef axis(Axis a) {
        return new EntityRef("governance", "credential-axis", a.name().toLowerCase(java.util.Locale.ROOT).replace('_', '-'));
    }

    void judge() {
        for (Credential c : rules.facts.credentials().credentials()) {
            CredentialPolicy p = rules.declared.credentialPolicy(c.account().source(), c.account().type()).orElse(null);
            if (p == null) {
                // G10 judges only the pairs a policy names (review correction 6).
                continue;
            }
            accountExpiry(c, p);
            passwordExpiry(c, p);
            passwordAge(c, p);
        }
        coverage();
    }

    /**
     * What a reader could not read of a source a policy names becomes a not-evaluable, grouped per object with its reasons, so
     * G05 counts the gap (review correction 8). A whole-source gap (dates not collected) is one object, the source itself.
     */
    private void coverage() {
        SortedMap<EntityRef, Set<Reason>> byObject = new TreeMap<>(Facts.REF);
        for (CredentialFacts.Unobserved u : rules.facts.credentials().unobserved()) {
            if (rules.declared.credentialPolicies().stream().noneMatch(k -> coversGap(k, u.object()))) {
                continue; // only the pairs a policy names: a whole-source gap by source, an account gap by source and type
            }
            byObject.computeIfAbsent(u.object(), k -> new java.util.TreeSet<>()).add(Reason.of(u.reason()));
        }
        byObject.forEach((object, reasons) -> rules.new Case(Rule.G10, object, COVERAGE).notEvaluable(reasons));
    }

    /** A whole-source gap (dates not collected) counts where any policy names the source; an account gap only where a policy names its type. */
    private static boolean coversGap(Declarations.CredentialPolicyKey k, EntityRef object) {
        if (!k.source().equals(object.source())) {
            return false;
        }
        return object.type().equals("credential-coverage") || k.type().equals(object.type());
    }

    // --- account-expiry -----------------------------------------------------------------------------

    private void accountExpiry(Credential c, CredentialPolicy p) {
        Case s = rules.new Case(Rule.G10, c.account(), ACCOUNT_EXPIRY);
        if (!rules.present(s, c.account(), c.observed())) {
            return; // only a current reading is judged (ADR-051 point 4); otherwise absent in a clean reading, else not evaluable
        }
        if (c.kind() == Kind.REFERENCED_SECRET) {
            // A referenced Secret has no account expiry: this axis can never open a finding, so it is not for G05.
            s.notApplicable("no-account-expiry");
            return;
        }
        if (isDatabaseRole(c)) {
            // A PostgreSQL role's only expiry is its password (VALID UNTIL); there is no separate account expiry.
            s.notApplicable("no-account-expiry");
            return;
        }
        expiry(s, c, c.accountExpiry(), p, Axis.ACCOUNT_EXPIRY, Severity.MEDIUM, false);
    }

    // --- password-expiry ----------------------------------------------------------------------------

    private void passwordExpiry(Credential c, CredentialPolicy p) {
        Case s = rules.new Case(Rule.G10, c.account(), PASSWORD_EXPIRY);
        if (!rules.present(s, c.account(), c.observed())) {
            return; // only a current reading is judged (ADR-051 point 4)
        }
        if (c.kind() == Kind.REFERENCED_SECRET) {
            // The Secret's rotation is not observed, but the policy asks for it: not evaluable, counted by G05.
            s.notEvaluable("k8s-secret-not-observed");
            return;
        }
        expiry(s, c, c.passwordExpiry(), p, Axis.PASSWORD_EXPIRY, Severity.LOW, p.expiryRequired());
    }

    // --- password-age -------------------------------------------------------------------------------

    private void passwordAge(Credential c, CredentialPolicy p) {
        if (p.maxAgeDays().isEmpty()) {
            // The policy does not ask about age for this pair: nothing to judge.
            return;
        }
        Case s = rules.new Case(Rule.G10, c.account(), PASSWORD_AGE);
        if (!rules.present(s, c.account(), c.observed())) {
            return; // only a current reading is judged (ADR-051 point 4)
        }
        if (c.managed()) {
            // A managed account delegates rotation: age can never apply. Taken from the fact, not the type.
            s.notApplicable("rotation-delegated");
            return;
        }
        if (c.kind() == Kind.REFERENCED_SECRET) {
            s.notEvaluable("k8s-secret-not-observed");
            return;
        }
        if (disabled(c)) {
            s.compliant(disabledReason(c), evidence(c, Axis.PASSWORD_AGE, "disabled", p));
            return;
        }
        if (c.enabled().isEmpty()) {
            s.notEvaluable(enabledNotObserved(c));
            return;
        }
        int maxAge = p.maxAgeDays().get();
        Instant now = rules.facts.evaluatedAt();
        switch (c.changedAt().state()) {
            case NOT_OBSERVED -> s.notEvaluable("age-not-observed");
            case NOT_SET -> s.notEvaluable("changed-at-not-set");
            case CHANGE_AT_NEXT_SIGN_IN -> s.compliant("change-at-next-sign-in", evidence(c, Axis.PASSWORD_AGE, "change-at-next-sign-in", p));
            case CHANGED -> {
                Instant tooOld = c.changedAt().at().get().plus(Duration.ofDays(maxAge));
                if (tooOld.isAfter(now)) {
                    s.compliant("within-max-age", evidence(c, Axis.PASSWORD_AGE, "within-max-age", p));
                } else if (tooOld.isAfter(c.observed().since())) {
                    // It crossed the maximum age after the reading: a later reading would judge it (review correction 4).
                    s.notEvaluable("read-before-expiry");
                } else {
                    violation(s, c, Axis.PASSWORD_AGE, State.OLDER_THAN_MAX_AGE, Severity.MEDIUM, p);
                }
            }
        }
    }

    // --- shared expiry logic for the account-expiry and password-expiry axes ------------------------

    private void expiry(Case s, Credential c, Expiry e, CredentialPolicy p, Axis axis, Severity expiredSeverity,
            boolean expiryRequired) {
        if (disabled(c)) {
            s.compliant(disabledReason(c), evidence(c, axis, "disabled", p));
            return;
        }
        if (c.enabled().isEmpty()) {
            s.notEvaluable(enabledNotObserved(c));
            return;
        }
        Instant now = rules.facts.evaluatedAt();
        switch (e.state()) {
            case NOT_OBSERVED -> s.notEvaluable(expiryNotObserved(axis));
            case CHANGE_AT_NEXT_SIGN_IN -> s.compliant("change-at-next-sign-in", evidence(c, axis, "change-at-next-sign-in", p));
            case NO_EXPIRY, NO_EXPIRY_SET, NOT_SET -> {
                if (expiryRequired) {
                    violation(s, c, axis, State.EXPIRY_REQUIRED_BUT_NONE, Severity.MEDIUM, p);
                } else {
                    // The password axis closes with its own reason `expiry-not-required`: the password has no expiry and
                    // the policy does not require one, whether the requirement was removed or never set (true in both cases).
                    String reason = axis == Axis.PASSWORD_EXPIRY ? "expiry-not-required" : "no-expiry";
                    s.compliant(reason, evidence(c, axis, reason, p));
                }
            }
            case EXPIRES -> {
                Instant at = e.at().orElseThrow();
                if (p.warnBeforeDays().isPresent()
                        && !at.minus(Duration.ofDays(p.warnBeforeDays().get())).isAfter(now)) {
                    violation(s, c, axis, State.EXPIRING, Severity.LOW, p);
                } else {
                    s.compliant("not-expired", evidence(c, axis, "not-expired", p));
                }
            }
            case EXPIRED, EXPIRED_NO_DATE -> {
                if (e.at().isPresent() && e.at().get().isAfter(c.observed().since())) {
                    // It expired after the reading: a later reading would judge it (review correction 4).
                    s.notEvaluable("read-before-expiry");
                } else {
                    violation(s, c, axis, State.EXPIRED, expiredSeverity, p);
                }
            }
        }
    }

    private void violation(Case s, Credential c, Axis axis, State state, Severity severity, CredentialPolicy p) {
        Finding.Detail detail = new CredentialOutOfPolicy(axis, state, p.maxAgeDays(), p.expiryRequired(), p.warnBeforeDays());
        List<String> condition = List.of(axis.name(), state.name(), p.maxAgeDays().map(String::valueOf).orElse("-"),
                String.valueOf(p.expiryRequired()), p.warnBeforeDays().map(String::valueOf).orElse("-"));
        Set<Reason> qualifications = new HashSet<>();
        if (isDatabaseRole(c) && state == State.EXPIRY_REQUIRED_BUT_NONE && c.existence() == CredentialFacts.Existence.NOT_OBSERVED) {
            // The gap is a missing VALID UNTIL, not the password: that it exists is not observed.
            qualifications.add(Reason.of("password-existence-not-observed"));
        }
        if (c.smartCardRequired()) {
            qualifications.add(Reason.of("smart-card-required"));
        }
        s.violation(severity, detail, condition, evidence(c, axis, state.name().toLowerCase(java.util.Locale.ROOT), p),
                qualifications);
    }

    private List<Evidence> evidence(Credential c, Axis axis, String state, CredentialPolicy p) {
        SortedMap<String, String> values = new TreeMap<>();
        values.put("axis", axis.name().toLowerCase(java.util.Locale.ROOT).replace('_', '-'));
        values.put("state", state);
        p.maxAgeDays().ifPresent(d -> values.put("maxAgeDays", d.toString()));
        values.put("expiryRequired", String.valueOf(p.expiryRequired()));
        p.warnBeforeDays().ifPresent(d -> values.put("warnBeforeDays", d.toString()));
        if (c.smartCardRequired()) {
            values.put("smartCardRequired", "true");
        }
        // No date: neither the condition nor the evidence carries the expiry or the change instant (review correction 1).
        return List.of(Evidence.of("credential", c.account(), c.observed(), values));
    }

    private boolean disabled(Credential c) {
        return c.enabled().isPresent() && !c.enabled().get();
    }

    private String disabledReason(Credential c) {
        return isDatabaseRole(c) ? "login-not-allowed" : "account-disabled";
    }

    private String enabledNotObserved(Credential c) {
        return isDatabaseRole(c) ? "login-not-observed" : "account-disabled-not-observed";
    }

    private static String expiryNotObserved(Axis axis) {
        return axis == Axis.ACCOUNT_EXPIRY ? "account-expiry-not-observed" : "password-expiry-not-observed";
    }

    private boolean isDatabaseRole(Credential c) {
        return c.account().type().equals(Declarations.DATABASE_ROLE);
    }
}
