package io.identivyr.governance;

/**
 * Module anchor for the governance module.
 *
 * <p>Gives the module a compiled type so that build tooling and architecture tests can identify it.
 * It carries no behaviour.
 */
public final class GovernanceModule {

    /** Stable module name, matching the Maven artifactId. */
    public static final String NAME = "governance";

    private GovernanceModule() {
    }
}
