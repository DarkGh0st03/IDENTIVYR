package io.identivyr.remediation;

/**
 * Module anchor for the remediation module.
 *
 * <p>Gives the module a compiled type so that build tooling and architecture tests can identify it.
 * It carries no behaviour.
 */
public final class RemediationModule {

    /** Stable module name, matching the Maven artifactId. */
    public static final String NAME = "remediation";

    private RemediationModule() {
    }
}
