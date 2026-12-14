package io.identivyr.evidence;

/**
 * Module anchor for the evidence module.
 *
 * <p>Gives the module a compiled type so that build tooling and architecture tests can identify it.
 * It carries no behaviour.
 */
public final class EvidenceModule {

    /** Stable module name, matching the Maven artifactId. */
    public static final String NAME = "evidence";

    private EvidenceModule() {
    }
}
