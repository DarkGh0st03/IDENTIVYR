package io.identivyr.governance;

import io.identivyr.access.EntityRef;
import java.util.Comparator;
import java.util.List;
import java.util.Objects;
import java.util.Optional;

/**
 * The credential metadata that the credential rule (G10) judges. ADR-051 point 1: governance does not read the projection,
 * so {@code core-app} translates the output of the credentials-report readers (CredentialsDirectory, CredentialsPostgresql,
 * CredentialsKubernetes) into this type and carries it on {@link Facts}. Only metadata, never a secret value.
 *
 * <p>A missing date is carried as its token ({@link ExpiryState#NOT_OBSERVED}, {@link ChangeState#NOT_OBSERVED}), never as
 * an absent generic fact: a date that went through {@code Item.text}/{@code Item.bool} of the account would make the account
 * not current for G01, G06 and G07 too. The instants are kept for the time test (ADR: a reading must be later than the
 * expiry) and are never put in a finding's evidence or condition.
 *
 * <p>One credential per account. The readers give one row per referenced Secret for a Kubernetes ServiceAccount, but G10
 * never judges a Secret's rotation, so {@code core-app} collapses them to one credential of kind {@link Kind#REFERENCED_SECRET}.
 *
 * <p>{@code unobserved} carries what a reader could not read of a source a policy names (its {@code missing}): a whole source
 * whose dates were not collected, an account referenced but not read, a Kubernetes reference that could not be read. G10
 * turns each into a not-evaluable, so the gap is grouped and counted by G05 and never read as "all in order".
 */
public record CredentialFacts(List<Credential> credentials, List<Unobserved> unobserved) {

    public static final CredentialFacts EMPTY = new CredentialFacts(List.of(), List.of());

    /** A source read for G10 that gives credentials of only one account. */
    public CredentialFacts(List<Credential> credentials) {
        this(credentials, List.of());
    }

    /**
     * Something a policy asks G10 to judge that a reader could not read.
     *
     * @param object the account, or the source itself where the gap is of the whole source (its native id is the source key)
     * @param reason the closed reason the reader gave (ad-dates-not-collected, ad-account-not-read, pg-role-not-read,
     *        k8s-service-account-not-read, k8s-references-unreadable)
     */
    public record Unobserved(EntityRef object, String reason) {

        public Unobserved {
            Objects.requireNonNull(object, "object");
            Objects.requireNonNull(reason, "reason");
        }
    }

    /** How credentials-report classifies the credential (FR-066). */
    public enum Kind { PASSWORD, REFERENCED_SECRET }

    /** The closed set of expiry states (FR-005 §4). The instant, where there is one, is used only for the time test. */
    public enum ExpiryState {
        EXPIRES, EXPIRED, EXPIRED_NO_DATE, CHANGE_AT_NEXT_SIGN_IN, NO_EXPIRY, NO_EXPIRY_SET, NOT_SET, NOT_OBSERVED
    }

    /** An expiry: its state, and the instant where the state carries one. */
    public record Expiry(ExpiryState state, Optional<java.time.Instant> at) {

        public static final Expiry NOT_OBSERVED = new Expiry(ExpiryState.NOT_OBSERVED, Optional.empty());

        public Expiry {
            Objects.requireNonNull(state, "state");
            Objects.requireNonNull(at, "at");
            if ((state == ExpiryState.EXPIRES || state == ExpiryState.EXPIRED) == at.isEmpty()) {
                throw new IllegalArgumentException("only expires and expired carry an instant: " + state);
            }
        }
    }

    /** When the credential last changed. */
    public enum ChangeState { CHANGED, CHANGE_AT_NEXT_SIGN_IN, NOT_SET, NOT_OBSERVED }

    /** When it last changed: its state, and the instant where the state carries one. */
    public record Changed(ChangeState state, Optional<java.time.Instant> at) {

        public static final Changed NOT_OBSERVED = new Changed(ChangeState.NOT_OBSERVED, Optional.empty());

        public Changed {
            Objects.requireNonNull(state, "state");
            Objects.requireNonNull(at, "at");
            if ((state == ChangeState.CHANGED) == at.isEmpty()) {
                throw new IllegalArgumentException("only changed carries an instant: " + state);
            }
        }
    }

    /** Persistence (FR-069). */
    public enum Persistence { YES, NO, ROTATION_DELEGATED, NOT_OBSERVED }

    /** Whether the credential is known to exist. */
    public enum Existence { YES, NOT_OBSERVED }

    /**
     * One credential of one account.
     *
     * @param account the account (source, type, native id); the finding is about this object
     * @param kind password or referenced secret
     * @param passwordExpiry the password expiry
     * @param accountExpiry the account expiry
     * @param changedAt when the credential last changed
     * @param persistent persistence (FR-069)
     * @param existence whether the credential is known to exist
     * @param enabled whether the account can currently sign in (Active Directory: not disabled; PostgreSQL: can_login);
     *        empty where that fact was not observed
     * @param smartCardRequired the account must use a smart card; its value is only noted in the evidence, it does not
     *        change the outcome
     * @param managed a managed service account (rotation delegated), taken from the fact, not the type
     * @param observed the standing of the reading; only {@link Observed#present()} supports a conclusion, and
     *        {@link Observed#since()} is the moment used for the time test
     */
    public record Credential(EntityRef account, Kind kind, Expiry passwordExpiry, Expiry accountExpiry, Changed changedAt,
            Persistence persistent, Existence existence, Optional<Boolean> enabled, boolean smartCardRequired,
            boolean managed, Observed observed) {

        public Credential {
            Objects.requireNonNull(account, "account");
            Objects.requireNonNull(kind, "kind");
            Objects.requireNonNull(passwordExpiry, "passwordExpiry");
            Objects.requireNonNull(accountExpiry, "accountExpiry");
            Objects.requireNonNull(changedAt, "changedAt");
            Objects.requireNonNull(persistent, "persistent");
            Objects.requireNonNull(existence, "existence");
            Objects.requireNonNull(enabled, "enabled");
            Objects.requireNonNull(observed, "observed");
        }
    }

    public CredentialFacts {
        List<Credential> out = credentials.stream().sorted(Comparator.comparing(Credential::account, Facts.REF)).toList();
        for (int i = 1; i < out.size(); i++) {
            if (out.get(i - 1).account().equals(out.get(i).account())) {
                throw new IllegalArgumentException("two credentials for one account: " + out.get(i).account());
            }
        }
        credentials = out;
        unobserved = unobserved.stream().sorted(Comparator.comparing((Unobserved u) -> u.object(), Facts.REF)
                .thenComparing(Unobserved::reason)).toList();
    }
}
