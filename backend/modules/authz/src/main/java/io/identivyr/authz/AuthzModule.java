package io.identivyr.authz;

/**
 * Module anchor for the authz module.
 *
 * <p>Gives the module a compiled type so that build tooling and architecture tests can identify it.
 * It carries no behaviour.
 */
public final class AuthzModule {

    /** Stable module name, matching the Maven artifactId. */
    public static final String NAME = "authz";

    private AuthzModule() {
    }
}
