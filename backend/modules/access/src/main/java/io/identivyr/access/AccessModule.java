package io.identivyr.access;

/**
 * Module anchor for the access module.
 *
 * <p>Gives the module a compiled type so that build tooling and architecture tests can identify it.
 * It carries no behaviour.
 */
public final class AccessModule {

    /** Stable module name, matching the Maven artifactId. */
    public static final String NAME = "access";

    private AccessModule() {
    }
}
