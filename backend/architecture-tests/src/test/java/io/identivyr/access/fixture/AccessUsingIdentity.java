package io.identivyr.access.fixture;

import io.identivyr.identity.IdentityModule;

/**
 * Violates the boundary on purpose: access must not know identities (ADR-046). A reference to a constant would
 * not do: the compiler inlines it and leaves no dependency in the bytecode (the Maven Enforcer sees it anyway).
 */
public class AccessUsingIdentity {

    public IdentityModule module;
}
