package io.identivyr.access.postgresql;

import java.util.Map;
import java.util.Optional;

/**
 * What a question may suppose about the login, because nothing observes it: {@code pg_hba.conf} admits the role to the database
 * from where it connects, the authentication succeeds, and a connection is free (ADR-049 §12). It is part of the question.
 */
public enum LoginAssumption {

    /** With a password, which {@code VALID UNTIL} can end. */
    PASSWORD("admitted-with-password"),
    /** With a certificate, by trust, or in any other way that takes no notice of {@code VALID UNTIL}. */
    WITHOUT_PASSWORD("admitted-without-password");

    public static final String KEY = "postgresql-login";

    final String value;

    LoginAssumption(String value) {
        this.value = value;
    }

    /** As the assumptions of an answer hold it. */
    public String value() {
        return value;
    }

    /** @param assumption {@code null} for none */
    static Map<String, String> assumptions(LoginAssumption assumption) {
        return assumption == null ? Map.of() : Map.of(KEY, assumption.value);
    }

    static Optional<LoginAssumption> in(Map<String, String> assumptions) {
        if (assumptions.isEmpty()) {
            return Optional.empty();
        }
        for (LoginAssumption a : values()) {
            if (assumptions.equals(assumptions(a))) {
                return Optional.of(a);
            }
        }
        throw new IllegalArgumentException("not an assumption about a login");
    }
}
