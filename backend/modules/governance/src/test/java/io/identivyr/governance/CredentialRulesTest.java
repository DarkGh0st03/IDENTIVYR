package io.identivyr.governance;

import static org.assertj.core.api.Assertions.assertThat;

import io.identivyr.access.EntityRef;
import io.identivyr.access.Reason;
import io.identivyr.governance.Assessment.Outcome;
import io.identivyr.governance.CredentialFacts.Changed;
import io.identivyr.governance.CredentialFacts.ChangeState;
import io.identivyr.governance.CredentialFacts.Credential;
import io.identivyr.governance.CredentialFacts.Existence;
import io.identivyr.governance.CredentialFacts.Expiry;
import io.identivyr.governance.CredentialFacts.ExpiryState;
import io.identivyr.governance.CredentialFacts.Kind;
import io.identivyr.governance.CredentialFacts.Persistence;
import io.identivyr.governance.Finding.CredentialOutOfPolicy;
import io.identivyr.governance.Finding.CredentialOutOfPolicy.Axis;
import io.identivyr.governance.Finding.CredentialOutOfPolicy.State;
import java.time.Duration;
import java.time.Instant;
import java.util.Optional;
import org.junit.jupiter.api.Test;

/** G10: the credential rule, one finding per axis, judged only for a declared policy and a current reading. */
class CredentialRulesTest {

    private static final Instant SINCE = World.NOW.minus(Duration.ofHours(1));

    private static final EntityRef AXIS_ACCOUNT = new EntityRef("governance", "credential-axis", "account-expiry");
    private static final EntityRef AXIS_PASSWORD = new EntityRef("governance", "credential-axis", "password-expiry");
    private static final EntityRef AXIS_AGE = new EntityRef("governance", "credential-axis", "password-age");

    @Test
    void withNoPolicyG10IsOffAndNothingIsJudged() {
        World w = new World();
        w.credentials.add(user("u1", expired(World.NOW.minus(Duration.ofDays(10))), noExpiry(), changed(World.NOW.minus(Duration.ofDays(5))), true));
        assertThat(World.findings(w.evaluate(), Rule.G10)).isEmpty();
        assertThat(w.evaluate().assessments().stream().noneMatch(a -> a.rule() == Rule.G10)).isTrue();
    }

    @Test
    void aSourceWhoseDatesWereNotCollectedIsNotEvaluableAndCountedByG05() {
        World w = new World();
        w.credentialPolicy("ad", "ad.user", null, true, null);
        w.credentialSourceGap("ad", "ad-dates-not-collected"); // the directory read, but collected no dates at all
        Evaluation e = w.evaluate();
        // No per-account finding, since no account could be judged...
        assertThat(World.findings(e, Rule.G10)).isEmpty();
        // ...but a G10 not-evaluable for the source carries the reason, so the gap is not silence.
        Assessment gap = e.assessments().stream().filter(a -> a.rule() == Rule.G10 && a.outcome() == Outcome.NOT_EVALUABLE
                && a.object().source().equals("ad")).findFirst().orElseThrow();
        assertThat(gap.reasons().stream().map(Reason::code)).contains("ad-dates-not-collected");
        // G05 raises one blind control for G10 that groups and counts the gap: it can never read as "all in order".
        Finding control = e.findings().stream().filter(f -> f.rule() == Rule.G05
                && f.detail() instanceof Finding.ControlNotEvaluable c && c.control() == Rule.G10).findFirst().orElseThrow();
        assertThat(((Finding.ControlNotEvaluable) control.detail()).objects()).containsKey("ad-dates-not-collected");
    }

    @Test
    void aGapOfAnAccountCountsOnlyIfAPolicyNamesItsType() {
        World w = new World();
        w.credentialPolicy("ad", "ad.user", null, true, null);
        for (String type : java.util.List.of("ad.user", "ad.computer")) {
            w.credentialGaps.add(new CredentialFacts.Unobserved(new EntityRef("ad", type, "x"), "ad-account-not-read"));
        }
        assertThat(w.evaluate().assessments().stream().filter(a -> a.rule() == Rule.G10).map(a -> a.object().type() + " " + a.outcome()))
                .containsExactly("ad.user NOT_EVALUABLE");
    }

    @Test
    void anExpiredPasswordThatIsStillEnabledIsAViolationWithNoDate() {
        World w = new World();
        w.credentialPolicy("ad", "ad.user", null, null, 14);
        Instant expiredAt = World.NOW.minus(Duration.ofDays(10));
        w.credentials.add(user("u1", expired(expiredAt), noExpiry(), changed(SINCE.minus(Duration.ofDays(1))), true));
        Evaluation e = w.evaluate();
        Finding f = finding(e, Axis.PASSWORD_EXPIRY);
        assertThat(((CredentialOutOfPolicy) f.detail()).state()).isEqualTo(State.EXPIRED);
        assertThat(f.severity()).isEqualTo(Severity.LOW);
        // No date anywhere in the finding's evidence or condition (review correction 1): not the expiry, not the change.
        String iso = expiredAt.toString();
        String changedIso = SINCE.minus(Duration.ofDays(1)).toString();
        assertThat(f.condition()).doesNotContain(iso).doesNotContain(changedIso);
        // No evidence value looks like an instant at all (a crude ISO-8601 check), so no date can slip through under any key.
        f.evidence().forEach(ev -> ev.values().values().forEach(v -> {
            assertThat(v).doesNotContain(iso).doesNotContain(changedIso).doesNotContainPattern("\\d{4}-\\d{2}-\\d{2}T");
        }));
        f.evidence().forEach(ev -> assertThat(ev.values()).doesNotContainKeys("expiry", "expiredAt", "date", "changedAt"));
    }

    @Test
    void anExpiredAccountStillEnabledIsMedium() {
        World w = new World();
        w.credentialPolicy("ad", "ad.user", null, null, 14);
        w.credentials.add(user("u1", noExpiry(), expired(World.NOW.minus(Duration.ofDays(2))), changed(SINCE), true));
        Finding f = finding(w.evaluate(), Axis.ACCOUNT_EXPIRY);
        assertThat(((CredentialOutOfPolicy) f.detail()).state()).isEqualTo(State.EXPIRED);
        assertThat(f.severity()).isEqualTo(Severity.MEDIUM);
    }

    @Test
    void aDisabledAccountIsCompliantOnEveryAxisSoTheFindingCloses() {
        World w = new World();
        w.credentialPolicy("ad", "ad.user", 30, true, null);
        w.credentials.add(user("u1", expired(World.NOW.minus(Duration.ofDays(2))), expired(World.NOW.minus(Duration.ofDays(2))),
                changed(World.NOW.minus(Duration.ofDays(400))), false));
        Evaluation e = w.evaluate();
        assertThat(World.findings(e, Rule.G10)).isEmpty();
        assertThat(axis(e, "u1", AXIS_ACCOUNT).outcome()).isEqualTo(Outcome.COMPLIANT);
        assertThat(axis(e, "u1", AXIS_PASSWORD).outcome()).isEqualTo(Outcome.COMPLIANT);
        assertThat(axis(e, "u1", AXIS_PASSWORD).reasons()).anyMatch(r -> r.code().equals("account-disabled"));
    }

    @Test
    void aPasswordThatExpiresAfterTheReadingIsNotEvaluable() {
        World w = new World();
        w.credentialPolicy("ad", "ad.user", null, null, 14);
        // Expired as of evaluation, but the expiry is after the reading started: a later reading would judge it.
        Instant afterReading = SINCE.plus(Duration.ofMinutes(10));
        w.credentials.add(user("u1", expired(afterReading), noExpiry(), changed(SINCE), true));
        Assessment a = axis(w.evaluate(), "u1", AXIS_PASSWORD);
        assertThat(a.outcome()).isEqualTo(Outcome.NOT_EVALUABLE);
        assertThat(a.reasons()).anyMatch(r -> r.code().equals("read-before-expiry"));
    }

    @Test
    void aMandatoryExpiryThatIsMissingIsAViolation() {
        World w = new World();
        w.credentialPolicy("ad", "ad.user", null, true, null);
        w.credentials.add(user("u1", noExpiry(), noExpiry(), changed(SINCE), true));
        Finding f = finding(w.evaluate(), Axis.PASSWORD_EXPIRY);
        assertThat(((CredentialOutOfPolicy) f.detail()).state()).isEqualTo(State.EXPIRY_REQUIRED_BUT_NONE);
        assertThat(f.severity()).isEqualTo(Severity.MEDIUM);
    }

    @Test
    void aPasswordInsideTheWarningWindowIsExpiringAndLow() {
        World w = new World();
        w.credentialPolicy("ad", "ad.user", null, null, 14);
        w.credentials.add(user("u1", new Expiry(ExpiryState.EXPIRES, Optional.of(World.NOW.plus(Duration.ofDays(3)))),
                noExpiry(), changed(SINCE), true));
        Finding f = finding(w.evaluate(), Axis.PASSWORD_EXPIRY);
        assertThat(((CredentialOutOfPolicy) f.detail()).state()).isEqualTo(State.EXPIRING);
        assertThat(f.severity()).isEqualTo(Severity.LOW);
    }

    @Test
    void aPasswordOlderThanTheMaximumAgeIsAViolationAndAFreshOneIsCompliant() {
        World old = new World();
        old.credentialPolicy("ad", "ad.user", 90, null, null);
        old.credentials.add(user("u1", noExpiry(), noExpiry(), changed(World.NOW.minus(Duration.ofDays(200))), true));
        Finding f = finding(old.evaluate(), Axis.PASSWORD_AGE);
        assertThat(((CredentialOutOfPolicy) f.detail()).state()).isEqualTo(State.OLDER_THAN_MAX_AGE);
        assertThat(f.severity()).isEqualTo(Severity.MEDIUM);

        World fresh = new World();
        fresh.credentialPolicy("ad", "ad.user", 90, null, null);
        fresh.credentials.add(user("u1", noExpiry(), noExpiry(), changed(World.NOW.minus(Duration.ofDays(10))), true));
        Evaluation e = fresh.evaluate();
        assertThat(axis(e, "u1", AXIS_AGE).outcome()).isEqualTo(Outcome.COMPLIANT);
        // No expiry is asked for (expiryRequired is not set), so a password that does not expire is compliant, not a violation.
        assertThat(axis(e, "u1", AXIS_PASSWORD).outcome()).isEqualTo(Outcome.COMPLIANT);
    }

    @Test
    void aPasswordExpiringBeyondTheWarningWindowIsCompliant() {
        World w = new World();
        w.credentialPolicy("ad", "ad.user", null, null, 14);
        // Expires in 60 days, the window is 14: not expiring yet.
        w.credentials.add(user("u1", new Expiry(ExpiryState.EXPIRES, Optional.of(World.NOW.plus(Duration.ofDays(60)))),
                noExpiry(), changed(SINCE), true));
        assertThat(World.findings(w.evaluate(), Rule.G10)).isEmpty();
        assertThat(axis(w.evaluate(), "u1", AXIS_PASSWORD).outcome()).isEqualTo(Outcome.COMPLIANT);
    }

    @Test
    void aPasswordThatCrossesTheMaximumAgeAfterTheReadingIsNotEvaluable() {
        World w = new World();
        w.credentialPolicy("ad", "ad.user", 90, null, null);
        // changed + 90 days lands between the reading start and now: a later reading would judge it (correction 4).
        Instant changed = SINCE.plus(Duration.ofMinutes(10)).minus(Duration.ofDays(90));
        w.credentials.add(user("u1", noExpiry(), noExpiry(), changed(changed), true));
        Assessment a = axis(w.evaluate(), "u1", AXIS_AGE);
        assertThat(a.outcome()).isEqualTo(Outcome.NOT_EVALUABLE);
        assertThat(a.reasons()).anyMatch(r -> r.code().equals("read-before-expiry"));
    }

    @Test
    void anAccountWhoseEnabledStateIsNotObservedIsNotEvaluable() {
        World w = new World();
        w.credentialPolicy("ad", "ad.user", null, true, null);
        w.credentials.add(new Credential(World.user("u1"), Kind.PASSWORD, expired(World.NOW.minus(Duration.ofDays(2))),
                expired(World.NOW.minus(Duration.ofDays(2))), changed(SINCE), Persistence.YES, Existence.YES,
                Optional.empty(), false, false, read(SINCE)));
        Evaluation e = w.evaluate();
        assertThat(World.findings(e, Rule.G10)).as("nothing is concluded when it is not known if the account can sign in").isEmpty();
        assertThat(axis(e, "u1", AXIS_ACCOUNT).outcome()).isEqualTo(Outcome.NOT_EVALUABLE);
        assertThat(axis(e, "u1", AXIS_PASSWORD).outcome()).isEqualTo(Outcome.NOT_EVALUABLE);
        assertThat(axis(e, "u1", AXIS_ACCOUNT).reasons()).anyMatch(r -> r.code().equals("account-disabled-not-observed"));
    }

    @Test
    void aPairWithNoPolicyIsNotJudgedEvenWhenAnotherPairIsOn() {
        World w = new World();
        w.databaseServer("pg");
        w.credentialPolicy("ad", "ad.user", null, true, null); // only ad.user has a policy
        w.credentials.add(user("u1", noExpiry(), noExpiry(), changed(SINCE), true));
        w.credentials.add(new Credential(World.role("16400"), Kind.PASSWORD, new Expiry(ExpiryState.NO_EXPIRY_SET, Optional.empty()),
                Expiry.NOT_OBSERVED, Changed.NOT_OBSERVED, Persistence.NOT_OBSERVED, Existence.NOT_OBSERVED, Optional.of(true),
                false, false, World.current("pg")));
        Evaluation e = w.evaluate();
        // The PostgreSQL role has no policy: G10 makes no assessment about it at all.
        assertThat(e.assessments().stream().filter(a -> a.rule() == Rule.G10 && a.object().nativeId().equals("16400"))).isEmpty();
    }

    @Test
    void aPostgresqlRoleHasAgeNotEvaluableAndMissingExpiryIsAboutValidUntil() {
        World w = new World();
        w.databaseServer("pg");
        w.credentialPolicy("pg", "pg.role", 90, true, null);
        w.credentials.add(new Credential(World.role("16400"), Kind.PASSWORD, new Expiry(ExpiryState.NO_EXPIRY_SET, Optional.empty()),
                new Expiry(ExpiryState.NOT_OBSERVED, Optional.empty()), Changed.NOT_OBSERVED, Persistence.NOT_OBSERVED,
                Existence.NOT_OBSERVED, Optional.of(true), false, false, World.current("pg")));
        Evaluation e = w.evaluate();
        assertThat(axis(e, "16400", AXIS_AGE).outcome()).isEqualTo(Outcome.NOT_EVALUABLE);
        assertThat(axis(e, "16400", AXIS_ACCOUNT).outcome()).as("a role has no account expiry of its own").isEqualTo(Outcome.NOT_APPLICABLE);
        Finding f = finding(e, Axis.PASSWORD_EXPIRY);
        assertThat(((CredentialOutOfPolicy) f.detail()).state()).isEqualTo(State.EXPIRY_REQUIRED_BUT_NONE);
        assertThat(f.qualifications()).anyMatch(r -> r.code().equals("password-existence-not-observed"));
    }

    @Test
    void aKubernetesSecretIsNotApplicableForTheAccountAndNotEvaluableForTheRest() {
        World w = new World();
        w.credentialPolicy("k8s", "k8s.service-account", 90, true, null);
        w.credentials.add(new Credential(World.serviceAccount("sa1"), Kind.REFERENCED_SECRET, Expiry.NOT_OBSERVED, Expiry.NOT_OBSERVED,
                Changed.NOT_OBSERVED, Persistence.NOT_OBSERVED, Existence.NOT_OBSERVED, Optional.empty(), false, false, World.current("namespace:a")));
        Evaluation e = w.evaluate();
        assertThat(axis(e, "sa1", AXIS_ACCOUNT).outcome()).isEqualTo(Outcome.NOT_APPLICABLE);
        assertThat(axis(e, "sa1", AXIS_PASSWORD).outcome()).isEqualTo(Outcome.NOT_EVALUABLE);
        assertThat(axis(e, "sa1", AXIS_PASSWORD).reasons()).anyMatch(r -> r.code().equals("k8s-secret-not-observed"));
        assertThat(axis(e, "sa1", AXIS_AGE).outcome()).isEqualTo(Outcome.NOT_EVALUABLE);
    }

    @Test
    void aManagedAccountHasAgeNotApplicable() {
        World w = new World();
        w.credentialPolicy("ad", "ad.user", 90, null, null);
        w.credentials.add(new Credential(World.user("gmsa1"), Kind.PASSWORD, noExpiry(), noExpiry(), changed(World.NOW.minus(Duration.ofDays(400))),
                Persistence.ROTATION_DELEGATED, Existence.YES, Optional.of(true), false, true, World.current("subtree:ou=x")));
        assertThat(axis(w.evaluate(), "gmsa1", AXIS_AGE).outcome()).isEqualTo(Outcome.NOT_APPLICABLE);
    }

    @Test
    void theSameKeyCarriesTheLifecycleFromExpiringToExpired() {
        World expiring = new World();
        expiring.credentialPolicy("ad", "ad.user", null, null, 14);
        expiring.credentials.add(user("u1", new Expiry(ExpiryState.EXPIRES, Optional.of(World.NOW.plus(Duration.ofDays(3)))),
                noExpiry(), changed(SINCE), true));
        Finding a = finding(expiring.evaluate(), Axis.PASSWORD_EXPIRY);

        World expired = new World();
        expired.credentialPolicy("ad", "ad.user", null, null, 14);
        expired.credentials.add(user("u1", expired(World.NOW.minus(Duration.ofDays(1))), noExpiry(), changed(SINCE), true));
        Finding b = finding(expired.evaluate(), Axis.PASSWORD_EXPIRY);

        assertThat(a.key()).isEqualTo(b.key()); // one key, the history shows the state change
        assertThat(a.condition()).isNotEqualTo(b.condition());
    }

    // --- helpers ------------------------------------------------------------------------------------

    @Test
    void aReadingThatIsNotCurrentIsNeverJudged() {
        // Expired and enabled on every axis: a violation if current. With an uncertain reading nothing may be concluded.
        for (Observed.Standing standing : java.util.List.of(Observed.Standing.QUALIFIED, Observed.Standing.UNKNOWN,
                Observed.Standing.OUT_OF_SCOPE)) {
            World w = new World();
            w.credentialPolicy("ad", "ad.user", 365, true, 14);
            w.credentials.add(atStanding(standing, true));
            Evaluation e = w.evaluate();
            assertThat(World.findings(e, Rule.G10)).as(standing.name()).isEmpty();
            for (EntityRef ax : java.util.List.of(AXIS_ACCOUNT, AXIS_PASSWORD, AXIS_AGE)) {
                assertThat(axis(e, "u1", ax).outcome()).as(standing + " " + ax).isEqualTo(Outcome.NOT_EVALUABLE);
            }
        }
    }

    @Test
    void aStaleReadingDoesNotCloseAFindingByDisabling() {
        World w = new World();
        w.credentialPolicy("ad", "ad.user", 30, true, null);
        // A disabled account would be COMPLIANT if current; on a non-current reading it must not close anything.
        w.credentials.add(atStanding(Observed.Standing.UNKNOWN, false));
        Assessment a = axis(w.evaluate(), "u1", AXIS_ACCOUNT);
        assertThat(a.outcome()).isEqualTo(Outcome.NOT_EVALUABLE);
        assertThat(a.reasons()).anyMatch(r -> r.code().equals("observation-not-current"));
    }

    @Test
    void anAccountGoneFromACompleteReadingClosesAsAbsent() {
        World w = new World();
        w.credentialPolicy("ad", "ad.user", null, null, 14);
        // Not observed now, but the directory's coverage is clean: the account is gone, so the axis closes as absent.
        w.credentials.add(atStanding(Observed.Standing.NOT_OBSERVED, true));
        Assessment a = axis(w.evaluate(), "u1", AXIS_PASSWORD);
        assertThat(a.outcome()).isEqualTo(Outcome.ABSENT);
        assertThat(a.reasons()).anyMatch(r -> r.code().equals("not-in-complete-reading"));
    }

    @Test
    void removingTheRequiredExpiryClosesTheAxisWithItsOwnReason() {
        // The entry stays (it still bounds the age), but the expiry is no longer required: the password axis is compliant
        // with its own reason, so a finding opened as "a required expiry is missing" reads as "the requirement was removed".
        World w = new World();
        w.credentialPolicy("ad", "ad.user", 365, false, null);
        w.credentials.add(user("u1", noExpiry(), noExpiry(), changed(SINCE), true));
        Assessment a = axis(w.evaluate(), "u1", AXIS_PASSWORD);
        assertThat(a.outcome()).isEqualTo(Outcome.COMPLIANT);
        assertThat(a.reasons()).anyMatch(r -> r.code().equals("expiry-not-required"));
    }

    @Test
    void anAccountInsideTheWarningWindowIsExpiringAndLow() {
        // warnBeforeDays applies to the account too (review correction): an account about to expire is EXPIRING, LOW.
        World w = new World();
        w.credentialPolicy("ad", "ad.user", null, null, 14);
        w.credentials.add(user("u1", noExpiry(), new Expiry(ExpiryState.EXPIRES, Optional.of(World.NOW.plus(Duration.ofDays(3)))),
                changed(SINCE), true));
        Finding f = finding(w.evaluate(), Axis.ACCOUNT_EXPIRY);
        assertThat(((CredentialOutOfPolicy) f.detail()).state()).isEqualTo(State.EXPIRING);
        assertThat(f.severity()).isEqualTo(Severity.LOW);
    }

    private static Credential user(String id, Expiry password, Expiry account, Changed changed, boolean enabled) {
        return new Credential(World.user(id), Kind.PASSWORD, password, account, changed, Persistence.YES, Existence.YES,
                Optional.of(enabled), false, false, read(SINCE));
    }

    /** u1, expired on account and password and over any age, at a given reading standing (for the present-gate tests). */
    private static Credential atStanding(Observed.Standing standing, boolean enabled) {
        return new Credential(World.user("u1"), Kind.PASSWORD, expired(World.NOW.minus(Duration.ofDays(10))),
                expired(World.NOW.minus(Duration.ofDays(10))), changed(World.NOW.minus(Duration.ofDays(400))),
                Persistence.YES, Existence.YES, Optional.of(enabled), false, false, read(SINCE, standing));
    }

    /** A current reading whose start is {@code since}, so the time test (expiry vs reading) can be exercised. */
    private static Observed read(Instant since) {
        return read(since, Observed.Standing.CURRENT);
    }

    private static Observed read(Instant since, Observed.Standing standing) {
        return new Observed("subtree:ou=x", standing, java.util.Set.of(), java.util.UUID.randomUUID(),
                java.util.UUID.randomUUID(), since, Observed.Age.FRESH);
    }

    private static Expiry expired(Instant at) {
        return new Expiry(ExpiryState.EXPIRED, Optional.of(at));
    }

    private static Expiry noExpiry() {
        return new Expiry(ExpiryState.NO_EXPIRY, Optional.empty());
    }

    private static Changed changed(Instant at) {
        return new Changed(ChangeState.CHANGED, Optional.of(at));
    }

    private static Finding finding(Evaluation e, Axis axis) {
        return e.findings().stream().filter(f -> f.rule() == Rule.G10)
                .filter(f -> ((CredentialOutOfPolicy) f.detail()).axis() == axis).findFirst().orElseThrow();
    }

    private static Assessment axis(Evaluation e, String id, EntityRef axis) {
        return e.assessments().stream().filter(a -> a.rule() == Rule.G10 && a.object().nativeId().equals(id)
                && a.related().equals(Optional.of(axis))).findFirst().orElseThrow();
    }
}
