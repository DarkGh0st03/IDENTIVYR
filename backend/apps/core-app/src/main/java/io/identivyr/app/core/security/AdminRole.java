package io.identivyr.app.core.security;

import java.util.Arrays;
import java.util.Collection;
import java.util.Optional;

/**
 * The roles of the administrative API: client roles of the core's audience at the identity provider (ADR-062).
 *
 * <p>{@link #PLATFORM_ADMIN} is the only role there was before them. It keeps every right that it had, so that an existing
 * installation loses no access, and gains none.
 */
public enum AdminRole {

    /** Reads what was observed, derived and found, people included. Not the ledger. */
    PLATFORM_VIEWER("platform-viewer"),
    /** Reads the same, and acts: closes a collection, asks for a correction. Not the ledger. */
    PLATFORM_OPERATOR("platform-operator"),
    /** Reads and verifies the ledger. Whoever has it changes nothing, whatever other role they have. */
    PLATFORM_AUDITOR("platform-auditor"),
    PLATFORM_ADMIN("platform-admin");

    private final String token;

    AdminRole(String token) {
        this.token = token;
    }

    /** The name in the token. */
    public String token() {
        return token;
    }

    /** The authority in Spring Security. */
    public String authority() {
        return "ROLE_" + name();
    }

    static Optional<AdminRole> ofToken(String name) {
        return Arrays.stream(values()).filter(role -> role.token.equals(name)).findFirst();
    }

    /** Whether one of the roles permits an administrative mutation, leaving {@link #PLATFORM_AUDITOR} aside. */
    static boolean anyActs(Collection<AdminRole> roles) {
        return roles.contains(PLATFORM_OPERATOR) || roles.contains(PLATFORM_ADMIN);
    }

    /** Whether these roles together permit an administrative mutation. */
    static boolean mayAct(Collection<AdminRole> roles) {
        return anyActs(roles) && !roles.contains(PLATFORM_AUDITOR);
    }
}
