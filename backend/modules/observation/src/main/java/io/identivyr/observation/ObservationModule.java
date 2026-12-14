package io.identivyr.observation;

/**
 * Module anchor for the observation module.
 *
 * <p>Gives the module a compiled type so that build tooling and architecture tests can identify it.
 * It carries no behaviour.
 */
public final class ObservationModule {

    /** Stable module name, matching the Maven artifactId. */
    public static final String NAME = "observation";

    private ObservationModule() {
    }
}
