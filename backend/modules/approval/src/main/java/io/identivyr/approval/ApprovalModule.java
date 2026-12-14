package io.identivyr.approval;

/**
 * Module anchor for the approval module.
 *
 * <p>Gives the module a compiled type so that build tooling and architecture tests can identify it.
 * It carries no behaviour.
 */
public final class ApprovalModule {

    /** Stable module name, matching the Maven artifactId. */
    public static final String NAME = "approval";

    private ApprovalModule() {
    }
}
