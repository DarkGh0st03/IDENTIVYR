package io.identivyr.identity;

/**
 * Module anchor for the identity module.
 *
 * <p>Gives the module a stable name for build tooling and architecture tests.
 */
public final class IdentityModule {

    /** Stable module name, matching the Maven artifactId. */
    public static final String NAME = "identity";

    private IdentityModule() {
    }
}
